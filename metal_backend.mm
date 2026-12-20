#include "backend.h"

namespace bloodhound {

bool metal_available() {
#if defined(__APPLE__)
    return true;
#else
    return false;
#endif
}

BackendCaps metal_caps() {
    BackendCaps c;
    c.checksum_scan = true;
    c.pbkdf2 = true;
    c.secp256k1 = true;
    c.name = "metal";
    return c;
}

} // namespace bloodhound
