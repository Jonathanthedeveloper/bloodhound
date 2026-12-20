#pragma once
#include "backend.h"
#include <memory>

namespace bloodhound {

bool vulkan_available();
BackendCaps vulkan_caps();
std::unique_ptr<ComputeBackend> create_vulkan_backend();

} // namespace bloodhound
