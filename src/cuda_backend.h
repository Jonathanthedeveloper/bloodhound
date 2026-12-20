#pragma once
#include "backend.h"
#include <memory>

namespace bloodhound {

bool cuda_available();
BackendCaps cuda_caps();
std::unique_ptr<ComputeBackend> create_cuda_backend();

} // namespace bloodhound
