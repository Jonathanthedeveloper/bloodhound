#include "vulkan_backend.h"
#include "util.h"

#ifndef BLOODHOUND_USE_VULKAN
  #define BLOODHOUND_USE_VULKAN 0
#endif

#if BLOODHOUND_USE_VULKAN
#include <vulkan/vulkan.h>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace bloodhound {
namespace {

uint32_t find_mem_type(const VkPhysicalDeviceMemoryProperties& props,
                       uint32_t type_bits,
                       VkMemoryPropertyFlags flags) {
    for (uint32_t i = 0; i < props.memoryTypeCount; ++i) {
        if ((type_bits & (1u << i)) && ((props.memoryTypes[i].propertyFlags & flags) == flags)) {
            return i;
        }
    }
    return UINT32_MAX;
}

bool create_instance(VkInstance& out) {
    VkApplicationInfo app{};
    app.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    app.pApplicationName = "bloodhound";
    app.apiVersion = VK_API_VERSION_1_1;

    // Portability drivers (MoltenVK on macOS, etc.) are only enumerated when
    // the app opts in to VK_KHR_portability_enumeration.
    bool have_portability = false;
#ifdef VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME
    uint32_t next_count = 0;
    if (vkEnumerateInstanceExtensionProperties(nullptr, &next_count, nullptr) == VK_SUCCESS) {
        std::vector<VkExtensionProperties> exts(next_count);
        if (vkEnumerateInstanceExtensionProperties(nullptr, &next_count, exts.data()) == VK_SUCCESS) {
            for (const auto& e : exts) {
                if (strcmp(e.extensionName, "VK_KHR_portability_enumeration") == 0) {
                    have_portability = true;
                    break;
                }
            }
        }
    }
#endif
    static const char* portability_ext = "VK_KHR_portability_enumeration";
    VkInstanceCreateInfo ici{};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &app;
#ifdef VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME
    if (have_portability) {
        ici.flags |= VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR;
        ici.enabledExtensionCount = 1;
        ici.ppEnabledExtensionNames = &portability_ext;
    }
#else
    (void)have_portability;
    (void)portability_ext;
#endif
    return vkCreateInstance(&ici, nullptr, &out) == VK_SUCCESS;
}

class VulkanComputeBackend : public ComputeBackend {
public:
    VulkanComputeBackend() : caps_(vulkan_caps()) {}
    ~VulkanComputeBackend() override { release_all(); }

    const BackendCaps& caps() const override { return caps_; }

    bool init_scan(const std::string& exe,
                   uint32_t grid_threads,
                   uint32_t tg_size,
                   uint64_t match_cap,
                   const std::vector<uint16_t>& cand_words) override {
        release_all();
        exe_ = exe;
        std::string spv_path = find_asset_path(exe, "sha256_scan.spv");
        if (spv_path.empty()) {
            std::cerr << "Cannot open sha256_scan.spv (compile src/sha256_scan.comp with glslc/glslangValidator)\n";
            return false;
        }
        std::ifstream f(spv_path, std::ios::binary | std::ios::ate);
        if (!f) return false;
        size_t fsz = (size_t)f.tellg();
        f.seekg(0);
        std::vector<uint32_t> spv((fsz + 3) / 4);
        f.read(reinterpret_cast<char*>(spv.data()), (std::streamsize)fsz);

        if (!create_instance(instance_)) return false;

        uint32_t ndev = 0;
        if (vkEnumeratePhysicalDevices(instance_, &ndev, nullptr) != VK_SUCCESS || ndev == 0) return false;
        std::vector<VkPhysicalDevice> devs(ndev);
        vkEnumeratePhysicalDevices(instance_, &ndev, devs.data());
        phys_ = devs[0];
        VkPhysicalDeviceProperties dprop{};
        vkGetPhysicalDeviceProperties(phys_, &dprop);
        dev_name_ = dprop.deviceName;
        vkGetPhysicalDeviceMemoryProperties(phys_, &mem_props_);

        uint32_t nqf = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(phys_, &nqf, nullptr);
        std::vector<VkQueueFamilyProperties> qfs(nqf);
        vkGetPhysicalDeviceQueueFamilyProperties(phys_, &nqf, qfs.data());
        qf_idx_ = UINT32_MAX;
        for (uint32_t i = 0; i < nqf; ++i) {
            if (qfs[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { qf_idx_ = i; break; }
        }
        if (qf_idx_ == UINT32_MAX) return false;

        float qprio = 1.0f;
        VkDeviceQueueCreateInfo qci{};
        qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
        qci.queueFamilyIndex = qf_idx_;
        qci.queueCount = 1;
        qci.pQueuePriorities = &qprio;
        VkPhysicalDeviceFeatures feats{};
        feats.shaderInt64 = VK_TRUE;
        VkDeviceCreateInfo dci{};
        dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
        dci.queueCreateInfoCount = 1;
        dci.pQueueCreateInfos = &qci;
        dci.pEnabledFeatures = &feats;
        if (vkCreateDevice(phys_, &dci, nullptr, &device_) != VK_SUCCESS) return false;
        vkGetDeviceQueue(device_, qf_idx_, 0, &queue_);

        VkShaderModuleCreateInfo smci{};
        smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        smci.codeSize = fsz;
        smci.pCode = spv.data();
        if (vkCreateShaderModule(device_, &smci, nullptr, &shader_) != VK_SUCCESS) return false;

        VkDescriptorSetLayoutBinding bindings[4]{};
        for (uint32_t i = 0; i < 4; ++i) {
            bindings[i].binding = i;
            bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            bindings[i].descriptorCount = 1;
            bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        }
        VkDescriptorSetLayoutCreateInfo dslci{};
        dslci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        dslci.bindingCount = 4;
        dslci.pBindings = bindings;
        if (vkCreateDescriptorSetLayout(device_, &dslci, nullptr, &dsl_) != VK_SUCCESS) return false;

        VkPipelineLayoutCreateInfo plci{};
        plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        plci.setLayoutCount = 1;
        plci.pSetLayouts = &dsl_;
        if (vkCreatePipelineLayout(device_, &plci, nullptr, &pl_) != VK_SUCCESS) return false;

        VkComputePipelineCreateInfo cpci{};
        cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cpci.stage.module = shader_;
        cpci.stage.pName = "main";
        cpci.layout = pl_;
        if (vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cpci, nullptr, &pipe_) != VK_SUCCESS) return false;

        cap_ = std::max<uint64_t>(256, match_cap);
        size_t cand_bytes = std::max<size_t>(4, ((cand_words.size() * sizeof(uint16_t) + 3) / 4) * 4);
        if (!create_buf(sizeof(Params), params_buf_, params_mem_)) return false;
        if (!create_buf(sizeof(uint32_t), count_buf_, count_mem_)) return false;
        if (!create_buf((size_t)cap_ * sizeof(uint64_t), match_buf_, match_mem_)) return false;
        if (!create_buf(cand_bytes, cand_buf_, cand_mem_)) return false;
        if (!cand_words.empty()) {
            void* mapped = nullptr;
            vkMapMemory(device_, cand_mem_, 0, cand_words.size() * sizeof(uint16_t), 0, &mapped);
            memcpy(mapped, cand_words.data(), cand_words.size() * sizeof(uint16_t));
            vkUnmapMemory(device_, cand_mem_);
        }

        VkDescriptorPoolSize psz{ VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 4 };
        VkDescriptorPoolCreateInfo dpci{};
        dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        dpci.maxSets = 1;
        dpci.poolSizeCount = 1;
        dpci.pPoolSizes = &psz;
        if (vkCreateDescriptorPool(device_, &dpci, nullptr, &dpool_) != VK_SUCCESS) return false;

        VkDescriptorSetAllocateInfo dsai{};
        dsai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        dsai.descriptorPool = dpool_;
        dsai.descriptorSetCount = 1;
        dsai.pSetLayouts = &dsl_;
        if (vkAllocateDescriptorSets(device_, &dsai, &dset_) != VK_SUCCESS) return false;

        VkDescriptorBufferInfo bis[4]{
            { params_buf_, 0, sizeof(Params) },
            { count_buf_, 0, sizeof(uint32_t) },
            { match_buf_, 0, (size_t)cap_ * sizeof(uint64_t) },
            { cand_buf_, 0, cand_bytes }
        };
        VkWriteDescriptorSet writes[4]{};
        for (uint32_t i = 0; i < 4; ++i) {
            writes[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            writes[i].dstSet = dset_;
            writes[i].dstBinding = i;
            writes[i].descriptorCount = 1;
            writes[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            writes[i].pBufferInfo = &bis[i];
        }
        vkUpdateDescriptorSets(device_, 4, writes, 0, nullptr);

        VkCommandPoolCreateInfo cmdpci{};
        cmdpci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
        cmdpci.queueFamilyIndex = qf_idx_;
        cmdpci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
        if (vkCreateCommandPool(device_, &cmdpci, nullptr, &cmdpool_) != VK_SUCCESS) return false;

        VkCommandBufferAllocateInfo cbai{};
        cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cbai.commandPool = cmdpool_;
        cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        cbai.commandBufferCount = 1;
        if (vkAllocateCommandBuffers(device_, &cbai, &cmdbuf_) != VK_SUCCESS) return false;

        uint32_t tg = std::max<uint32_t>(1, tg_size > 0 ? tg_size : 256);
        uint32_t grid = std::max<uint32_t>(grid_threads > 0 ? grid_threads : 262144, tg);
        groups_ = (grid + tg - 1) / tg;
        return true;
    }

    bool scan_batch(const Params& params,
                    std::vector<uint64_t>& out_matches,
                    uint32_t& out_total) override {
        if (!pipe_ || !cmdbuf_) return false;
        Params p = params;
        p.max_matches = (uint32_t)cap_;
        void* mapped = nullptr;
        vkMapMemory(device_, params_mem_, 0, sizeof(Params), 0, &mapped);
        memcpy(mapped, &p, sizeof(Params));
        vkUnmapMemory(device_, params_mem_);

        uint32_t zero = 0;
        vkMapMemory(device_, count_mem_, 0, sizeof(uint32_t), 0, &mapped);
        memcpy(mapped, &zero, sizeof(uint32_t));
        vkUnmapMemory(device_, count_mem_);

        vkResetCommandBuffer(cmdbuf_, 0);
        VkCommandBufferBeginInfo bi{};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        vkBeginCommandBuffer(cmdbuf_, &bi);
        vkCmdBindPipeline(cmdbuf_, VK_PIPELINE_BIND_POINT_COMPUTE, pipe_);
        vkCmdBindDescriptorSets(cmdbuf_, VK_PIPELINE_BIND_POINT_COMPUTE, pl_, 0, 1, &dset_, 0, nullptr);
        vkCmdDispatch(cmdbuf_, groups_, 1, 1);
        vkEndCommandBuffer(cmdbuf_);

        VkSubmitInfo si{};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &cmdbuf_;
        if (vkQueueSubmit(queue_, 1, &si, VK_NULL_HANDLE) != VK_SUCCESS) return false;
        if (vkQueueWaitIdle(queue_) != VK_SUCCESS) return false;

        vkMapMemory(device_, count_mem_, 0, sizeof(uint32_t), 0, &mapped);
        memcpy(&out_total, mapped, sizeof(uint32_t));
        vkUnmapMemory(device_, count_mem_);

        uint32_t take = std::min<uint32_t>(out_total, (uint32_t)cap_);
        out_matches.resize(take);
        if (take > 0) {
            vkMapMemory(device_, match_mem_, 0, (size_t)take * sizeof(uint64_t), 0, &mapped);
            memcpy(out_matches.data(), mapped, (size_t)take * sizeof(uint64_t));
            vkUnmapMemory(device_, match_mem_);
        }
        return true;
    }

    bool secp_scalarmult(const unsigned char* privs,
                         size_t n,
                         unsigned char* jac_out) override {
        if (n == 0) return true;
        if (!device_ || !queue_) return false;
        if (!secp_pipe_ && !ensure_secp()) return false;
        if (!secp_in_buf_ || n > secp_cap_) {
            release_buf(secp_in_buf_, secp_in_mem_);
            release_buf(secp_out_buf_, secp_out_mem_);
            secp_cap_ = n;
            if (!create_buf(secp_cap_ * 32, secp_in_buf_, secp_in_mem_)) return false;
            if (!create_buf(secp_cap_ * 96, secp_out_buf_, secp_out_mem_)) return false;
            if (!update_secp_descriptors()) return false;
        }
        std::vector<uint32_t> packed(n * 8);
        for (size_t i = 0; i < n; ++i) {
            const unsigned char* p = privs + i * 32;
            for (uint32_t limb = 0; limb < 8; ++limb) {
                uint32_t off = (7u - limb) * 4u;
                packed[i * 8 + limb] = ((uint32_t)p[off] << 24) |
                                       ((uint32_t)p[off + 1] << 16) |
                                       ((uint32_t)p[off + 2] << 8) |
                                       (uint32_t)p[off + 3];
            }
        }
        void* mapped = nullptr;
        if (vkMapMemory(device_, secp_in_mem_, 0, n * 32, 0, &mapped) != VK_SUCCESS) return false;
        memcpy(mapped, packed.data(), n * 32);
        vkUnmapMemory(device_, secp_in_mem_);
        uint32_t cnt = (uint32_t)n;
        if (vkMapMemory(device_, secp_count_mem_, 0, sizeof(uint32_t), 0, &mapped) != VK_SUCCESS) return false;
        memcpy(mapped, &cnt, sizeof(uint32_t));
        vkUnmapMemory(device_, secp_count_mem_);

        vkResetCommandBuffer(secp_cmdbuf_, 0);
        VkCommandBufferBeginInfo bi{};
        bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
        vkBeginCommandBuffer(secp_cmdbuf_, &bi);
        vkCmdBindPipeline(secp_cmdbuf_, VK_PIPELINE_BIND_POINT_COMPUTE, secp_pipe_);
        vkCmdBindDescriptorSets(secp_cmdbuf_, VK_PIPELINE_BIND_POINT_COMPUTE, secp_pl_,
                                0, 1, &secp_dset_, 0, nullptr);
        const uint32_t local = 64u;
        uint32_t groups = ((uint32_t)n + local - 1u) / local;
        vkCmdDispatch(secp_cmdbuf_, groups, 1, 1);
        vkEndCommandBuffer(secp_cmdbuf_);

        VkSubmitInfo si{};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &secp_cmdbuf_;
        if (vkQueueSubmit(queue_, 1, &si, VK_NULL_HANDLE) != VK_SUCCESS) return false;
        if (vkQueueWaitIdle(queue_) != VK_SUCCESS) return false;

        if (vkMapMemory(device_, secp_out_mem_, 0, n * 96, 0, &mapped) != VK_SUCCESS) return false;
        const uint32_t* w = (const uint32_t*)mapped;
        for (size_t i = 0; i < n; ++i) {
            for (uint32_t c = 0; c < 3u; ++c) {
                for (uint32_t limb = 0; limb < 8u; ++limb) {
                    uint32_t v = w[i * 24 + c * 8 + limb];
                    unsigned char* q = jac_out + i * 96 + c * 32 + (7u - limb) * 4u;
                    q[0] = (unsigned char)(v >> 24);
                    q[1] = (unsigned char)(v >> 16);
                    q[2] = (unsigned char)(v >> 8);
                    q[3] = (unsigned char)v;
                }
            }
        }
        vkUnmapMemory(device_, secp_out_mem_);
        return true;
    }

    std::string device_name() const override { return dev_name_.empty() ? "Vulkan" : dev_name_; }

private:
    bool update_secp_descriptors() {
        VkDescriptorBufferInfo bis[4]{
            { secp_in_buf_, 0, secp_cap_ * 32 },
            { secp_out_buf_, 0, secp_cap_ * 96 },
            { secp_count_buf_, 0, sizeof(uint32_t) },
            { secp_table_buf_, 0, (size_t)64 * 16 * 64 }
        };
        VkWriteDescriptorSet writes[4]{};
        for (uint32_t i = 0; i < 4; ++i) {
            writes[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
            writes[i].dstSet = secp_dset_;
            writes[i].dstBinding = i;
            writes[i].descriptorCount = 1;
            writes[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            writes[i].pBufferInfo = &bis[i];
        }
        vkUpdateDescriptorSets(device_, 4, writes, 0, nullptr);
        return true;
    }

    bool ensure_secp() {
        if (secp_pipe_) return true;
        if (!device_ || !queue_ || !cmdpool_) return false;
        std::string spv_path = find_asset_path(exe_.empty() ? "bloodhound" : exe_, "secp256k1.spv");
        if (spv_path.empty()) {
            std::cerr << "Cannot open secp256k1.spv (compile src/secp256k1.comp with glslc/glslangValidator)\n";
            return false;
        }
        std::ifstream f(spv_path, std::ios::binary | std::ios::ate);
        if (!f) return false;
        size_t fsz = (size_t)f.tellg();
        f.seekg(0);
        std::vector<uint32_t> spv((fsz + 3) / 4);
        f.read(reinterpret_cast<char*>(spv.data()), (std::streamsize)fsz);

        VkShaderModuleCreateInfo smci{};
        smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
        smci.codeSize = fsz;
        smci.pCode = spv.data();
        if (vkCreateShaderModule(device_, &smci, nullptr, &secp_shader_) != VK_SUCCESS) return false;

        VkDescriptorSetLayoutBinding bindings[4]{};
        for (uint32_t i = 0; i < 4; ++i) {
            bindings[i].binding = i;
            bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
            bindings[i].descriptorCount = 1;
            bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
        }
        VkDescriptorSetLayoutCreateInfo dslci{};
        dslci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
        dslci.bindingCount = 4;
        dslci.pBindings = bindings;
        if (vkCreateDescriptorSetLayout(device_, &dslci, nullptr, &secp_dsl_) != VK_SUCCESS) return false;

        VkPipelineLayoutCreateInfo plci{};
        plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
        plci.setLayoutCount = 1;
        plci.pSetLayouts = &secp_dsl_;
        if (vkCreatePipelineLayout(device_, &plci, nullptr, &secp_pl_) != VK_SUCCESS) return false;

        VkComputePipelineCreateInfo cpci{};
        cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
        cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cpci.stage.module = secp_shader_;
        cpci.stage.pName = "main";
        cpci.layout = secp_pl_;
        if (vkCreateComputePipelines(device_, VK_NULL_HANDLE, 1, &cpci, nullptr, &secp_pipe_) != VK_SUCCESS) {
            std::cerr << "Vulkan secp compute pipeline creation failed\n";
            return false;
        }

        if (!create_buf(sizeof(uint32_t), secp_count_buf_, secp_count_mem_)) return false;
        if (!create_buf((size_t)64 * 16 * 64, secp_table_buf_, secp_table_mem_)) return false;
        std::vector<unsigned char> tbl = build_comb_table();
        std::vector<uint32_t> tbl_words(tbl.size() / 4);
        for (size_t e = 0; e < (size_t)64 * 16; ++e) {
            const unsigned char* eb = tbl.data() + e * 64;
            for (int c = 0; c < 2; ++c) {
                for (uint32_t limb = 0; limb < 8; ++limb) {
                    const unsigned char* p = eb + c * 32 + (7u - limb) * 4u;
                    tbl_words[e * 16 + c * 8 + limb] =
                        ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                        ((uint32_t)p[2] << 8) | (uint32_t)p[3];
                }
            }
        }
        void* mapped = nullptr;
        if (vkMapMemory(device_, secp_table_mem_, 0, tbl_words.size() * sizeof(uint32_t), 0, &mapped) != VK_SUCCESS)
            return false;
        memcpy(mapped, tbl_words.data(), tbl_words.size() * sizeof(uint32_t));
        vkUnmapMemory(device_, secp_table_mem_);

        VkDescriptorPoolSize psz{ VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 4 };
        VkDescriptorPoolCreateInfo dpci{};
        dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
        dpci.maxSets = 1;
        dpci.poolSizeCount = 1;
        dpci.pPoolSizes = &psz;
        if (vkCreateDescriptorPool(device_, &dpci, nullptr, &secp_dpool_) != VK_SUCCESS) return false;

        VkDescriptorSetAllocateInfo dsai{};
        dsai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
        dsai.descriptorPool = secp_dpool_;
        dsai.descriptorSetCount = 1;
        dsai.pSetLayouts = &secp_dsl_;
        if (vkAllocateDescriptorSets(device_, &dsai, &secp_dset_) != VK_SUCCESS) return false;

        VkCommandBufferAllocateInfo cbai{};
        cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
        cbai.commandPool = cmdpool_;
        cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
        cbai.commandBufferCount = 1;
        if (vkAllocateCommandBuffers(device_, &cbai, &secp_cmdbuf_) != VK_SUCCESS) return false;
        return true;
    }

    bool create_buf(size_t bytes, VkBuffer& buf, VkDeviceMemory& mem) {
        VkBufferCreateInfo bci{};
        bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bci.size = bytes;
        bci.usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT;
        bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (vkCreateBuffer(device_, &bci, nullptr, &buf) != VK_SUCCESS) return false;
        VkMemoryRequirements req{};
        vkGetBufferMemoryRequirements(device_, buf, &req);
        uint32_t mt = find_mem_type(mem_props_, req.memoryTypeBits,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
        if (mt == UINT32_MAX) return false;
        VkMemoryAllocateInfo mai{};
        mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        mai.allocationSize = req.size;
        mai.memoryTypeIndex = mt;
        if (vkAllocateMemory(device_, &mai, nullptr, &mem) != VK_SUCCESS) return false;
        return vkBindBufferMemory(device_, buf, mem, 0) == VK_SUCCESS;
    }

    void release_buf(VkBuffer& b, VkDeviceMemory& m) {
        if (b && device_) { vkDestroyBuffer(device_, b, nullptr); b = VK_NULL_HANDLE; }
        if (m && device_) { vkFreeMemory(device_, m, nullptr); m = VK_NULL_HANDLE; }
    }

    void release_all() {
        if (device_) vkDeviceWaitIdle(device_);
        release_buf(secp_out_buf_, secp_out_mem_);
        release_buf(secp_in_buf_, secp_in_mem_);
        release_buf(secp_table_buf_, secp_table_mem_);
        release_buf(secp_count_buf_, secp_count_mem_);
        secp_cmdbuf_ = VK_NULL_HANDLE;
        if (secp_dpool_ && device_) { vkDestroyDescriptorPool(device_, secp_dpool_, nullptr); secp_dpool_ = VK_NULL_HANDLE; }
        if (secp_pipe_ && device_) { vkDestroyPipeline(device_, secp_pipe_, nullptr); secp_pipe_ = VK_NULL_HANDLE; }
        if (secp_pl_ && device_) { vkDestroyPipelineLayout(device_, secp_pl_, nullptr); secp_pl_ = VK_NULL_HANDLE; }
        if (secp_dsl_ && device_) { vkDestroyDescriptorSetLayout(device_, secp_dsl_, nullptr); secp_dsl_ = VK_NULL_HANDLE; }
        if (secp_shader_ && device_) { vkDestroyShaderModule(device_, secp_shader_, nullptr); secp_shader_ = VK_NULL_HANDLE; }
        secp_cap_ = 0;
        release_buf(cand_buf_, cand_mem_);
        release_buf(match_buf_, match_mem_);
        release_buf(count_buf_, count_mem_);
        release_buf(params_buf_, params_mem_);
        if (cmdpool_ && device_) { vkDestroyCommandPool(device_, cmdpool_, nullptr); cmdpool_ = VK_NULL_HANDLE; }
        if (dpool_ && device_) { vkDestroyDescriptorPool(device_, dpool_, nullptr); dpool_ = VK_NULL_HANDLE; }
        if (pipe_ && device_) { vkDestroyPipeline(device_, pipe_, nullptr); pipe_ = VK_NULL_HANDLE; }
        if (pl_ && device_) { vkDestroyPipelineLayout(device_, pl_, nullptr); pl_ = VK_NULL_HANDLE; }
        if (dsl_ && device_) { vkDestroyDescriptorSetLayout(device_, dsl_, nullptr); dsl_ = VK_NULL_HANDLE; }
        if (shader_ && device_) { vkDestroyShaderModule(device_, shader_, nullptr); shader_ = VK_NULL_HANDLE; }
        if (device_) { vkDestroyDevice(device_, nullptr); device_ = VK_NULL_HANDLE; }
        if (instance_) { vkDestroyInstance(instance_, nullptr); instance_ = VK_NULL_HANDLE; }
    }

    BackendCaps caps_;
    VkInstance instance_ = VK_NULL_HANDLE;
    VkPhysicalDevice phys_ = VK_NULL_HANDLE;
    VkPhysicalDeviceMemoryProperties mem_props_{};
    VkDevice device_ = VK_NULL_HANDLE;
    VkQueue queue_ = VK_NULL_HANDLE;
    uint32_t qf_idx_ = 0;
    VkShaderModule shader_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout dsl_ = VK_NULL_HANDLE;
    VkPipelineLayout pl_ = VK_NULL_HANDLE;
    VkPipeline pipe_ = VK_NULL_HANDLE;
    VkDescriptorPool dpool_ = VK_NULL_HANDLE;
    VkDescriptorSet dset_ = VK_NULL_HANDLE;
    VkCommandPool cmdpool_ = VK_NULL_HANDLE;
    VkCommandBuffer cmdbuf_ = VK_NULL_HANDLE;
    VkBuffer params_buf_ = VK_NULL_HANDLE, count_buf_ = VK_NULL_HANDLE;
    VkBuffer match_buf_ = VK_NULL_HANDLE, cand_buf_ = VK_NULL_HANDLE;
    VkDeviceMemory params_mem_ = VK_NULL_HANDLE, count_mem_ = VK_NULL_HANDLE;
    VkDeviceMemory match_mem_ = VK_NULL_HANDLE, cand_mem_ = VK_NULL_HANDLE;
    VkShaderModule secp_shader_ = VK_NULL_HANDLE;
    VkDescriptorSetLayout secp_dsl_ = VK_NULL_HANDLE;
    VkPipelineLayout secp_pl_ = VK_NULL_HANDLE;
    VkPipeline secp_pipe_ = VK_NULL_HANDLE;
    VkDescriptorPool secp_dpool_ = VK_NULL_HANDLE;
    VkDescriptorSet secp_dset_ = VK_NULL_HANDLE;
    VkCommandBuffer secp_cmdbuf_ = VK_NULL_HANDLE;
    VkBuffer secp_in_buf_ = VK_NULL_HANDLE, secp_out_buf_ = VK_NULL_HANDLE;
    VkBuffer secp_count_buf_ = VK_NULL_HANDLE, secp_table_buf_ = VK_NULL_HANDLE;
    VkDeviceMemory secp_in_mem_ = VK_NULL_HANDLE, secp_out_mem_ = VK_NULL_HANDLE;
    VkDeviceMemory secp_count_mem_ = VK_NULL_HANDLE, secp_table_mem_ = VK_NULL_HANDLE;
    uint64_t cap_ = 0;
    size_t secp_cap_ = 0;
    uint32_t groups_ = 1;
    std::string dev_name_;
    std::string exe_;
};

} // namespace

bool vulkan_available() {
    VkInstance inst = VK_NULL_HANDLE;
    if (!create_instance(inst)) return false;
    uint32_t ndev = 0;
    bool ok = (vkEnumeratePhysicalDevices(inst, &ndev, nullptr) == VK_SUCCESS && ndev > 0);
    vkDestroyInstance(inst, nullptr);
    return ok;
}

BackendCaps vulkan_caps() {
    BackendCaps c;
    c.checksum_scan = vulkan_available();
    c.pbkdf2 = false;     // CPU PBKDF2 fallback
    c.secp256k1 = vulkan_available();
    c.name = "vulkan";
    return c;
}

std::unique_ptr<ComputeBackend> create_vulkan_backend() {
    if (!vulkan_available()) return nullptr;
    return std::make_unique<VulkanComputeBackend>();
}

} // namespace bloodhound
#else
namespace bloodhound {

bool vulkan_available() { return false; }

BackendCaps vulkan_caps() {
    BackendCaps c;
    c.checksum_scan = false;
    c.pbkdf2 = false;
    c.secp256k1 = false;
    c.name = "vulkan";
    return c;
}

std::unique_ptr<ComputeBackend> create_vulkan_backend() { return nullptr; }

} // namespace bloodhound
#endif
