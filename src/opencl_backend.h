#pragma once
#include "backend.h"
#include <memory>

namespace bloodhound {

bool opencl_available();
BackendCaps opencl_caps();
std::unique_ptr<ComputeBackend> create_opencl_backend();

} // namespace bloodhound
