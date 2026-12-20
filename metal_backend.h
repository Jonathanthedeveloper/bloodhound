#pragma once
#include <string>
#if defined(__APPLE__)
#include <Metal/Metal.h>
#endif

namespace bloodhound {
bool metal_available();
}

bool run_fe_selftest(const std::string &exe, int n);
bool run_secp_selftest(const std::string &exe, int n);

#if defined(__APPLE__)
id<MTLLibrary> load_secp_library(id<MTLDevice> device, const std::string &exe);
#endif
