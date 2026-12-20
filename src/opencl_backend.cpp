#include "opencl_backend.h"
#include "bip39.h"
#include "util.h"

#ifndef BLOODHOUND_USE_OPENCL
  #define BLOODHOUND_USE_OPENCL 0
#endif

#if BLOODHOUND_USE_OPENCL
  #define CL_TARGET_OPENCL_VERSION 120
  #define CL_SILENCE_DEPRECATION
  #ifdef __APPLE__
    #include <OpenCL/opencl.h>
  #else
    #include <CL/cl.h>
  #endif
#endif

#include <algorithm>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace bloodhound {

#if BLOODHOUND_USE_OPENCL
namespace {

bool pick_opencl_device(cl_device_id& out_dev, std::string* out_name = nullptr) {
    cl_uint nplat = 0;
    if (clGetPlatformIDs(0, nullptr, &nplat) != CL_SUCCESS || nplat == 0) return false;
    std::vector<cl_platform_id> plats(nplat);
    if (clGetPlatformIDs(nplat, plats.data(), nullptr) != CL_SUCCESS) return false;

    // Prefer GPU devices across all platforms, fall back to any device (e.g. PoCL/CPU).
    const cl_device_type types[] = { CL_DEVICE_TYPE_GPU, CL_DEVICE_TYPE_ALL };
    for (cl_device_type dt : types) {
        for (cl_platform_id plat : plats) {
            cl_uint ndev = 0;
            if (clGetDeviceIDs(plat, dt, 0, nullptr, &ndev) != CL_SUCCESS || ndev == 0) continue;
            std::vector<cl_device_id> devs(ndev);
            if (clGetDeviceIDs(plat, dt, ndev, devs.data(), nullptr) != CL_SUCCESS) continue;
            out_dev = devs[0];
            if (out_name) {
                char buf[256] = {0};
                if (clGetDeviceInfo(out_dev, CL_DEVICE_NAME, sizeof(buf) - 1, buf, nullptr) == CL_SUCCESS)
                    *out_name = buf;
            }
            return true;
        }
    }
    return false;
}

class OpenCLComputeBackend : public ComputeBackend {
public:
    OpenCLComputeBackend() : caps_(opencl_caps()) {}

    ~OpenCLComputeBackend() override {
        release_all();
    }

    const BackendCaps& caps() const override { return caps_; }

    bool init_scan(const std::string& exe,
                   uint32_t grid_threads,
                   uint32_t tg_size,
                   uint64_t match_cap,
                   const std::vector<uint16_t>& cand_words) override {
        release_all();
        exe_ = exe;
        if (!pick_opencl_device(device_, &dev_name_)) {
            std::cerr << "No OpenCL device available\n";
            return false;
        }
        cl_int err = CL_SUCCESS;
        ctx_ = clCreateContext(nullptr, 1, &device_, nullptr, nullptr, &err);
        if (!ctx_ || err != CL_SUCCESS) {
            std::cerr << "OpenCL clCreateContext failed (" << err << ")\n";
            return false;
        }
        queue_ = clCreateCommandQueue(ctx_, device_, 0, &err);
        if (!queue_ || err != CL_SUCCESS) {
            std::cerr << "OpenCL clCreateCommandQueue failed (" << err << ")\n";
            return false;
        }
        std::string path = find_asset_path(exe, "sha256_scan.cl");
        if (path.empty()) {
            std::cerr << "Cannot open sha256_scan.cl (looked next to executable and in src/)\n";
            return false;
        }
        std::ifstream kf(path);
        if (!kf) {
            std::cerr << "Cannot read " << path << "\n";
            return false;
        }
        std::string src((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
        const char* sp = src.c_str();
        size_t slen = src.size();
        program_ = clCreateProgramWithSource(ctx_, 1, &sp, &slen, &err);
        if (!program_ || err != CL_SUCCESS) {
            std::cerr << "OpenCL clCreateProgramWithSource failed (" << err << ")\n";
            return false;
        }
        err = clBuildProgram(program_, 1, &device_, "", nullptr, nullptr);
        if (err != CL_SUCCESS) {
            size_t log_sz = 0;
            clGetProgramBuildInfo(program_, device_, CL_PROGRAM_BUILD_LOG, 0, nullptr, &log_sz);
            std::string log(log_sz, '\0');
            if (log_sz > 0)
                clGetProgramBuildInfo(program_, device_, CL_PROGRAM_BUILD_LOG, log_sz, log.data(), nullptr);
            std::cerr << "OpenCL kernel compile failed for " << path << ":\n" << log << "\n";
            return false;
        }
        scan_kernel_ = clCreateKernel(program_, "scan_generic_kernel", &err);
        if (!scan_kernel_ || err != CL_SUCCESS) {
            std::cerr << "OpenCL scan_generic_kernel not found (" << err << ")\n";
            return false;
        }
        seed_kernel_ = clCreateKernel(program_, "bip39_seed_kernel", &err);
        if (!seed_kernel_ || err != CL_SUCCESS) {
            // Non-fatal: PBKDF2 can fall back to CPU.
            seed_kernel_ = nullptr;
        }

        cap_ = std::max<uint64_t>(256, match_cap);
        params_buf_ = clCreateBuffer(ctx_, CL_MEM_READ_ONLY, sizeof(Params), nullptr, &err);
        count_buf_ = clCreateBuffer(ctx_, CL_MEM_READ_WRITE, sizeof(uint32_t), nullptr, &err);
        match_buf_ = clCreateBuffer(ctx_, CL_MEM_WRITE_ONLY, (size_t)cap_ * sizeof(uint64_t), nullptr, &err);
        size_t cc = std::max<size_t>(1, cand_words.size());
        cand_buf_ = clCreateBuffer(ctx_, CL_MEM_READ_ONLY, cc * sizeof(uint16_t), nullptr, &err);
        if (!params_buf_ || !count_buf_ || !match_buf_ || !cand_buf_) {
            std::cerr << "OpenCL buffer allocation failed\n";
            return false;
        }
        if (!cand_words.empty()) {
            clEnqueueWriteBuffer(queue_, cand_buf_, CL_TRUE, 0,
                                 cand_words.size() * sizeof(uint16_t),
                                 cand_words.data(), 0, nullptr, nullptr);
        }

        size_t max_wg = 256;
        clGetKernelWorkGroupInfo(scan_kernel_, device_, CL_KERNEL_WORK_GROUP_SIZE,
                                 sizeof(max_wg), &max_wg, nullptr);
        tg_ = std::min<size_t>(tg_size > 0 ? tg_size : 256, std::max<size_t>(1, max_wg));
        grid_ = std::max<size_t>(grid_threads > 0 ? grid_threads : 262144, tg_);
        grid_ = (grid_ / tg_) * tg_;
        return true;
    }

    bool scan_batch(const Params& params,
                    std::vector<uint64_t>& out_matches,
                    uint32_t& out_total) override {
        if (!scan_kernel_ || !queue_) return false;
        Params p = params;
        p.max_matches = (uint32_t)cap_;
        uint32_t zero = 0;
        if (clEnqueueWriteBuffer(queue_, params_buf_, CL_FALSE, 0, sizeof(p), &p, 0, nullptr, nullptr) != CL_SUCCESS)
            return false;
        if (clEnqueueWriteBuffer(queue_, count_buf_, CL_FALSE, 0, sizeof(zero), &zero, 0, nullptr, nullptr) != CL_SUCCESS)
            return false;

        cl_int err = CL_SUCCESS;
        err |= clSetKernelArg(scan_kernel_, 0, sizeof(cl_mem), &params_buf_);
        err |= clSetKernelArg(scan_kernel_, 1, sizeof(cl_mem), &count_buf_);
        err |= clSetKernelArg(scan_kernel_, 2, sizeof(cl_mem), &match_buf_);
        err |= clSetKernelArg(scan_kernel_, 3, sizeof(cl_mem), &cand_buf_);
        if (err != CL_SUCCESS) return false;

        size_t gsize = grid_;
        size_t lsize = tg_;
        err = clEnqueueNDRangeKernel(queue_, scan_kernel_, 1, nullptr, &gsize, &lsize, 0, nullptr, nullptr);
        if (err != CL_SUCCESS) return false;

        err = clEnqueueReadBuffer(queue_, count_buf_, CL_TRUE, 0, sizeof(out_total), &out_total, 0, nullptr, nullptr);
        if (err != CL_SUCCESS) return false;

        uint32_t take = std::min<uint32_t>(out_total, (uint32_t)cap_);
        out_matches.resize(take);
        if (take > 0) {
            err = clEnqueueReadBuffer(queue_, match_buf_, CL_TRUE, 0,
                                      (size_t)take * sizeof(uint64_t),
                                      out_matches.data(), 0, nullptr, nullptr);
            if (err != CL_SUCCESS) return false;
        }
        return true;
    }

    bool pbkdf2_batch(const std::vector<std::string>& phrases,
                      size_t off, size_t n,
                      const std::string& passphrase_nfkd,
                      unsigned char* out_seeds) override {
        if (!seed_kernel_ || !queue_ || n == 0) return n == 0;
        if (n > seed_cap_) {
            wipe_buffer(pw_buf_, seed_cap_ * SEED_STRIDE);
            wipe_buffer(seed_buf_, seed_cap_ * 64);
            if (pw_buf_) clReleaseMemObject(pw_buf_);
            if (seed_buf_) clReleaseMemObject(seed_buf_);
            cl_int err = CL_SUCCESS;
            seed_cap_ = n;
            pw_buf_ = clCreateBuffer(ctx_, CL_MEM_READ_ONLY, seed_cap_ * SEED_STRIDE, nullptr, &err);
            seed_buf_ = clCreateBuffer(ctx_, CL_MEM_WRITE_ONLY, seed_cap_ * 64, nullptr, &err);
            if (!sp_buf_) sp_buf_ = clCreateBuffer(ctx_, CL_MEM_READ_ONLY, sizeof(SeedParams), nullptr, &err);
            if (!pw_buf_ || !seed_buf_ || !sp_buf_) return false;
        }
        std::vector<unsigned char> pw(n * SEED_STRIDE, 0);
        for (size_t i = 0; i < n; ++i) {
            const std::string& ph = phrases[off + i];
            uint16_t len = (uint16_t)std::min<size_t>(ph.size(), SEED_STRIDE - 2);
            unsigned char* rec = pw.data() + i * SEED_STRIDE;
            rec[0] = (unsigned char)(len & 0xffu);
            rec[1] = (unsigned char)(len >> 8u);
            memcpy(rec + 2, ph.data(), len);
        }
        SeedParams sp;
        memset(&sp, 0, sizeof(sp));
        sp.stride = (uint32_t)SEED_STRIDE;
        sp.base = 0;
        sp.count = (uint32_t)n;
        if (!seed_params_set_salt(sp, passphrase_nfkd)) {
            secure_wipe(pw.data(), pw.size());
            secure_wipe(&sp, sizeof(sp));
            return false;
        }

        cl_int werr = clEnqueueWriteBuffer(queue_, pw_buf_, CL_TRUE, 0, pw.size(), pw.data(), 0, nullptr, nullptr);
        secure_wipe(pw.data(), pw.size());
        if (werr != CL_SUCCESS) {
            secure_wipe(&sp, sizeof(sp));
            return false;
        }
        werr = clEnqueueWriteBuffer(queue_, sp_buf_, CL_TRUE, 0, sizeof(sp), &sp, 0, nullptr, nullptr);
        secure_wipe(&sp, sizeof(sp));
        if (werr != CL_SUCCESS) {
            wipe_buffer(pw_buf_, seed_cap_ * SEED_STRIDE);
            return false;
        }

        cl_int err = CL_SUCCESS;
        err |= clSetKernelArg(seed_kernel_, 0, sizeof(cl_mem), &pw_buf_);
        err |= clSetKernelArg(seed_kernel_, 1, sizeof(cl_mem), &sp_buf_);
        err |= clSetKernelArg(seed_kernel_, 2, sizeof(cl_mem), &seed_buf_);
        bool ok = false;
        if (err == CL_SUCCESS) {
            size_t lsize = 64;
            size_t max_wg = 64;
            clGetKernelWorkGroupInfo(seed_kernel_, device_, CL_KERNEL_WORK_GROUP_SIZE,
                                     sizeof(max_wg), &max_wg, nullptr);
            lsize = std::min<size_t>(lsize, std::max<size_t>(1, max_wg));
            size_t gsize = ((n + lsize - 1) / lsize) * lsize;
            err = clEnqueueNDRangeKernel(queue_, seed_kernel_, 1, nullptr, &gsize, &lsize, 0, nullptr, nullptr);
            if (err == CL_SUCCESS) {
                err = clEnqueueReadBuffer(queue_, seed_buf_, CL_TRUE, 0, n * 64, out_seeds, 0, nullptr, nullptr);
                ok = (err == CL_SUCCESS);
            }
        }
        wipe_buffer(pw_buf_, seed_cap_ * SEED_STRIDE);
        wipe_buffer(sp_buf_, sizeof(SeedParams));
        wipe_buffer(seed_buf_, seed_cap_ * 64);
        return ok;
    }

    bool secp_scalarmult(const unsigned char* privs,
                         size_t n,
                         unsigned char* jac_out) override {
        if (n == 0) return true;
        if (!ctx_ || !queue_) return false;
        if (!secp_kernel_ && !ensure_secp()) return false;
        if (n > secp_cap_) {
            wipe_buffer(secp_in_buf_, secp_cap_ * 32);
            wipe_buffer(secp_out_buf_, secp_cap_ * 96);
            if (secp_in_buf_) { clReleaseMemObject(secp_in_buf_); secp_in_buf_ = nullptr; }
            if (secp_out_buf_) { clReleaseMemObject(secp_out_buf_); secp_out_buf_ = nullptr; }
            cl_int err = CL_SUCCESS;
            secp_cap_ = n;
            secp_in_buf_ = clCreateBuffer(ctx_, CL_MEM_READ_ONLY, secp_cap_ * 32, nullptr, &err);
            if (!secp_in_buf_ || err != CL_SUCCESS) return false;
            secp_out_buf_ = clCreateBuffer(ctx_, CL_MEM_WRITE_ONLY, secp_cap_ * 96, nullptr, &err);
            if (!secp_out_buf_ || err != CL_SUCCESS) return false;
        }
        cl_int err = clEnqueueWriteBuffer(queue_, secp_in_buf_, CL_TRUE, 0,
                                          n * 32, privs, 0, nullptr, nullptr);
        if (err != CL_SUCCESS) return false;
        uint32_t cnt = (uint32_t)n;
        err = CL_SUCCESS;
        err |= clSetKernelArg(secp_kernel_, 0, sizeof(cl_mem), &secp_in_buf_);
        err |= clSetKernelArg(secp_kernel_, 1, sizeof(cl_mem), &secp_out_buf_);
        err |= clSetKernelArg(secp_kernel_, 2, sizeof(uint32_t), &cnt);
        err |= clSetKernelArg(secp_kernel_, 3, sizeof(cl_mem), &secp_table_buf_);
        bool ok = false;
        if (err == CL_SUCCESS) {
            size_t max_wg = 64;
            clGetKernelWorkGroupInfo(secp_kernel_, device_, CL_KERNEL_WORK_GROUP_SIZE,
                                     sizeof(max_wg), &max_wg, nullptr);
            size_t lsize = std::min<size_t>(64, std::max<size_t>(1, max_wg));
            size_t gsize = ((n + lsize - 1) / lsize) * lsize;
            err = clEnqueueNDRangeKernel(queue_, secp_kernel_, 1, nullptr, &gsize, &lsize,
                                         0, nullptr, nullptr);
            if (err == CL_SUCCESS) {
                err = clEnqueueReadBuffer(queue_, secp_out_buf_, CL_TRUE, 0,
                                          n * 96, jac_out, 0, nullptr, nullptr);
                ok = (err == CL_SUCCESS);
            }
        }
        wipe_buffer(secp_in_buf_, secp_cap_ * 32);
        wipe_buffer(secp_out_buf_, secp_cap_ * 96);
        return ok;
    }

    std::string device_name() const override {
        return dev_name_.empty() ? "OpenCL" : dev_name_;
    }

private:
    void wipe_buffer(cl_mem buf, size_t bytes) {
        if (!queue_ || !buf || !bytes) return;
        unsigned char zero = 0;
        if (clEnqueueFillBuffer(queue_, buf, &zero, 1, 0, bytes, 0, nullptr, nullptr) == CL_SUCCESS)
            clFinish(queue_);
    }

    bool ensure_secp() {
        if (secp_kernel_) return true;
        if (!ctx_ || !queue_ || !device_) return false;
        std::string path = find_asset_path(exe_.empty() ? "bloodhound" : exe_, "secp256k1.cl");
        if (path.empty()) {
            std::cerr << "Cannot open secp256k1.cl (looked next to executable and in src/)\n";
            return false;
        }
        std::ifstream kf(path);
        if (!kf) {
            std::cerr << "Cannot read " << path << "\n";
            return false;
        }
        std::string src((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
        const char* sp = src.c_str();
        size_t slen = src.size();
        cl_int err = CL_SUCCESS;
        secp_program_ = clCreateProgramWithSource(ctx_, 1, &sp, &slen, &err);
        if (!secp_program_ || err != CL_SUCCESS) {
            std::cerr << "OpenCL clCreateProgramWithSource failed for secp256k1.cl (" << err << ")\n";
            return false;
        }
        err = clBuildProgram(secp_program_, 1, &device_, "", nullptr, nullptr);
        if (err != CL_SUCCESS) {
            size_t log_sz = 0;
            clGetProgramBuildInfo(secp_program_, device_, CL_PROGRAM_BUILD_LOG, 0, nullptr, &log_sz);
            std::string log(log_sz, '\0');
            if (log_sz > 0)
                clGetProgramBuildInfo(secp_program_, device_, CL_PROGRAM_BUILD_LOG, log_sz, log.data(), nullptr);
            std::cerr << "OpenCL kernel compile failed for " << path << ":\n" << log << "\n";
            return false;
        }
        secp_kernel_ = clCreateKernel(secp_program_, "secp_pub_comb_kernel", &err);
        if (!secp_kernel_ || err != CL_SUCCESS) {
            std::cerr << "OpenCL secp_pub_comb_kernel not found (" << err << ")\n";
            return false;
        }
        std::vector<unsigned char> tbl = build_comb_table();
        secp_table_buf_ = clCreateBuffer(ctx_, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR,
                                         tbl.size(), tbl.data(), &err);
        if (!secp_table_buf_ || err != CL_SUCCESS) {
            std::cerr << "OpenCL comb table allocation failed (" << err << ")\n";
            return false;
        }
        return true;
    }

    void release_all() {
        if (secp_out_buf_) { clReleaseMemObject(secp_out_buf_); secp_out_buf_ = nullptr; }
        if (secp_in_buf_) { clReleaseMemObject(secp_in_buf_); secp_in_buf_ = nullptr; }
        if (secp_table_buf_) { clReleaseMemObject(secp_table_buf_); secp_table_buf_ = nullptr; }
        if (secp_kernel_) { clReleaseKernel(secp_kernel_); secp_kernel_ = nullptr; }
        if (secp_program_) { clReleaseProgram(secp_program_); secp_program_ = nullptr; }
        if (sp_buf_) { clReleaseMemObject(sp_buf_); sp_buf_ = nullptr; }
        if (seed_buf_) { clReleaseMemObject(seed_buf_); seed_buf_ = nullptr; }
        if (pw_buf_) { clReleaseMemObject(pw_buf_); pw_buf_ = nullptr; }
        if (cand_buf_) { clReleaseMemObject(cand_buf_); cand_buf_ = nullptr; }
        if (match_buf_) { clReleaseMemObject(match_buf_); match_buf_ = nullptr; }
        if (count_buf_) { clReleaseMemObject(count_buf_); count_buf_ = nullptr; }
        if (params_buf_) { clReleaseMemObject(params_buf_); params_buf_ = nullptr; }
        if (seed_kernel_) { clReleaseKernel(seed_kernel_); seed_kernel_ = nullptr; }
        if (scan_kernel_) { clReleaseKernel(scan_kernel_); scan_kernel_ = nullptr; }
        if (program_) { clReleaseProgram(program_); program_ = nullptr; }
        if (queue_) { clReleaseCommandQueue(queue_); queue_ = nullptr; }
        if (ctx_) { clReleaseContext(ctx_); ctx_ = nullptr; }
        seed_cap_ = 0;
        secp_cap_ = 0;
    }

    BackendCaps caps_;
    cl_device_id device_ = nullptr;
    cl_context ctx_ = nullptr;
    cl_command_queue queue_ = nullptr;
    cl_program program_ = nullptr;
    cl_kernel scan_kernel_ = nullptr;
    cl_kernel seed_kernel_ = nullptr;
    cl_program secp_program_ = nullptr;
    cl_kernel secp_kernel_ = nullptr;
    cl_mem params_buf_ = nullptr;
    cl_mem count_buf_ = nullptr;
    cl_mem match_buf_ = nullptr;
    cl_mem cand_buf_ = nullptr;
    cl_mem pw_buf_ = nullptr;
    cl_mem seed_buf_ = nullptr;
    cl_mem sp_buf_ = nullptr;
    cl_mem secp_table_buf_ = nullptr;
    cl_mem secp_in_buf_ = nullptr;
    cl_mem secp_out_buf_ = nullptr;
    uint64_t cap_ = 0;
    size_t grid_ = 0;
    size_t tg_ = 256;
    size_t seed_cap_ = 0;
    size_t secp_cap_ = 0;
    std::string dev_name_;
    std::string exe_;
};

} // namespace
#endif

bool opencl_available() {
#if BLOODHOUND_USE_OPENCL
    cl_device_id dev = nullptr;
    return pick_opencl_device(dev);
#else
    return false;
#endif
}

BackendCaps opencl_caps() {
    BackendCaps c;
    c.checksum_scan = opencl_available();
    c.pbkdf2 = opencl_available();
    c.secp256k1 = opencl_available();
    c.name = "opencl";
    return c;
}

std::unique_ptr<ComputeBackend> create_opencl_backend() {
#if BLOODHOUND_USE_OPENCL
    if (!opencl_available()) return nullptr;
    return std::make_unique<OpenCLComputeBackend>();
#else
    return nullptr;
#endif
}

} // namespace bloodhound
