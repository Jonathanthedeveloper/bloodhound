#include "backend.h"
#include <iostream>

namespace bloodhound {

BackendCaps cpu_caps();
#if defined(__APPLE__)
BackendCaps metal_caps();
bool metal_available();
#endif

BackendCaps select_backend(BackendKind kind) {
    if (kind == BackendKind::Cpu) return cpu_caps();
#if defined(__APPLE__)
    if (kind == BackendKind::Metal || kind == BackendKind::Auto) return metal_caps();
#else
    (void)kind;
#endif
    return cpu_caps();
}

} // namespace bloodhound
