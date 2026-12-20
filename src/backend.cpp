#include "backend.h"

namespace bloodhound {

BackendCaps cpu_caps();
std::unique_ptr<ComputeBackend> create_cpu_backend();

#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
BackendCaps metal_caps();
bool metal_available();
std::unique_ptr<ComputeBackend> create_metal_backend();
#endif

#if defined(BLOODHOUND_USE_CUDA) && BLOODHOUND_USE_CUDA
BackendCaps cuda_caps();
bool cuda_available();
std::unique_ptr<ComputeBackend> create_cuda_backend();
#endif

#if defined(BLOODHOUND_USE_VULKAN) && BLOODHOUND_USE_VULKAN
BackendCaps vulkan_caps();
bool vulkan_available();
std::unique_ptr<ComputeBackend> create_vulkan_backend();
#endif

#if defined(BLOODHOUND_USE_OPENCL) && BLOODHOUND_USE_OPENCL
BackendCaps opencl_caps();
bool opencl_available();
std::unique_ptr<ComputeBackend> create_opencl_backend();
#endif

bool backend_available(BackendKind kind) {
    switch (kind) {
        case BackendKind::Cpu:
            return true;
        case BackendKind::Metal:
#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
            return metal_available();
#else
            return false;
#endif
        case BackendKind::Cuda:
#if defined(BLOODHOUND_USE_CUDA) && BLOODHOUND_USE_CUDA
            return cuda_available();
#else
            return false;
#endif
        case BackendKind::Vulkan:
#if defined(BLOODHOUND_USE_VULKAN) && BLOODHOUND_USE_VULKAN
            return vulkan_available();
#else
            return false;
#endif
        case BackendKind::OpenCL:
#if defined(BLOODHOUND_USE_OPENCL) && BLOODHOUND_USE_OPENCL
            return opencl_available();
#else
            return false;
#endif
        case BackendKind::Auto:
        default:
            return true;
    }
}

BackendCaps select_backend(BackendKind kind) {
    switch (kind) {
        case BackendKind::Cpu:
            return cpu_caps();
        case BackendKind::Metal:
#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
            return metal_caps();
#else
            {
                BackendCaps c;
                c.name = "metal";
                return c;
            }
#endif
        case BackendKind::Cuda:
#if defined(BLOODHOUND_USE_CUDA) && BLOODHOUND_USE_CUDA
            return cuda_caps();
#else
            {
                BackendCaps c;
                c.name = "cuda";
                return c;
            }
#endif
        case BackendKind::Vulkan:
#if defined(BLOODHOUND_USE_VULKAN) && BLOODHOUND_USE_VULKAN
            return vulkan_caps();
#else
            {
                BackendCaps c;
                c.name = "vulkan";
                return c;
            }
#endif
        case BackendKind::OpenCL:
#if defined(BLOODHOUND_USE_OPENCL) && BLOODHOUND_USE_OPENCL
            return opencl_caps();
#else
            {
                BackendCaps c;
                c.name = "opencl";
                return c;
            }
#endif
        case BackendKind::Auto:
        default:
#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
            if (metal_available()) return metal_caps();
#endif
#if defined(BLOODHOUND_USE_CUDA) && BLOODHOUND_USE_CUDA
            if (cuda_available()) return cuda_caps();
#endif
#if defined(BLOODHOUND_USE_VULKAN) && BLOODHOUND_USE_VULKAN
            if (vulkan_available()) return vulkan_caps();
#endif
#if defined(BLOODHOUND_USE_OPENCL) && BLOODHOUND_USE_OPENCL
            if (opencl_available()) return opencl_caps();
#endif
            return cpu_caps();
    }
}

std::unique_ptr<ComputeBackend> create_backend(BackendKind kind) {
    switch (kind) {
        case BackendKind::Cpu:
            return create_cpu_backend();
        case BackendKind::Metal:
#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
            return create_metal_backend();
#else
            return nullptr;
#endif
        case BackendKind::Cuda:
#if defined(BLOODHOUND_USE_CUDA) && BLOODHOUND_USE_CUDA
            return create_cuda_backend();
#else
            return nullptr;
#endif
        case BackendKind::Vulkan:
#if defined(BLOODHOUND_USE_VULKAN) && BLOODHOUND_USE_VULKAN
            return create_vulkan_backend();
#else
            return nullptr;
#endif
        case BackendKind::OpenCL:
#if defined(BLOODHOUND_USE_OPENCL) && BLOODHOUND_USE_OPENCL
            return create_opencl_backend();
#else
            return nullptr;
#endif
        case BackendKind::Auto:
        default:
#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
            if (metal_available()) return create_metal_backend();
#endif
#if defined(BLOODHOUND_USE_CUDA) && BLOODHOUND_USE_CUDA
            if (cuda_available()) return create_cuda_backend();
#endif
#if defined(BLOODHOUND_USE_VULKAN) && BLOODHOUND_USE_VULKAN
            if (vulkan_available()) return create_vulkan_backend();
#endif
#if defined(BLOODHOUND_USE_OPENCL) && BLOODHOUND_USE_OPENCL
            if (opencl_available()) return create_opencl_backend();
#endif
            return create_cpu_backend();
    }
}

} // namespace bloodhound
