#include "backend.h"

namespace bloodhound {

BackendCaps cpu_caps() {
    BackendCaps c;
    c.checksum_scan = true; // CPU fallback exists
    c.pbkdf2 = true;
    c.secp256k1 = true;
    c.name = "cpu";
    return c;
}

} // namespace bloodhound
