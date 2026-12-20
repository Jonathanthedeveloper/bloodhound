#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace bloodhound {

enum class BackendKind { Auto, Cpu, Metal, Vulkan, Cuda, OpenCL };

struct BackendCaps {
    bool checksum_scan = false;
    bool pbkdf2 = false;
    bool secp256k1 = false;
    const char* name = "cpu";
};

inline BackendKind parse_backend(const std::string& s) {
    if (s == "auto") return BackendKind::Auto;
    if (s == "cpu") return BackendKind::Cpu;
    if (s == "metal") return BackendKind::Metal;
    if (s == "vulkan") return BackendKind::Vulkan;
    if (s == "cuda") return BackendKind::Cuda;
    if (s == "opencl") return BackendKind::OpenCL;
    return BackendKind::Auto;
}

} // namespace bloodhound
