#pragma once
#include "core_types.h"
#include <cstddef>
#include <string>
#include <vector>

namespace bloodhound {
class ComputeBackend;
}

// Batched secp256k1 address derivation for a chunk of `n` seeds along one path.
// BIP32 CKD (HMAC-SHA512) and affine conversion run on the CPU in parallel; all
// EC scalar multiplies (non-hardened parent pubkeys + final pubkey) are batched
// onto `backend` via ComputeBackend::secp_scalarmult. Fills out_addr[i] with
// each candidate's address ("" on failure). Returns false if the backend's
// scalar multiplication fails.
bool gpu_secp_addresses(bloodhound::ComputeBackend &backend,
                        const unsigned char *seeds, size_t n,
                        const std::vector<PathStep> &path, ChainKind chain,
                        AddrType addr_type, unsigned nthreads,
                        std::vector<std::string> &out_addr);

// Validate a backend's batched secp256k1 k*G against OpenSSL over `n` scalars.
bool run_backend_secp_selftest(const std::string &exe,
                               const std::string &backend_name,
                               int n);
