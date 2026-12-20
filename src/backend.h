#pragma once
#include "core_types.h"
#include <cstddef>
#include <cstdint>
#include <memory>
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

class ComputeBackend {
public:
    virtual ~ComputeBackend() = default;
    virtual const BackendCaps& caps() const = 0;

    // Initialize checksum-scan (and optional PBKDF2) resources.
    virtual bool init_scan(const std::string& exe,
                           uint32_t grid_threads,
                           uint32_t tg_size,
                           uint64_t match_cap,
                           const std::vector<uint16_t>& cand_words) {
        (void)exe; (void)grid_threads; (void)tg_size;
        (void)match_cap; (void)cand_words;
        return false;
    }

    // Run one checksum-scan batch. Writes up to `match_cap` counters into
    // `out_matches` and sets `out_total` to the total number of matches seen
    // (which may exceed `match_cap` on overflow).
    virtual bool scan_batch(const Params& params,
                            std::vector<uint64_t>& out_matches,
                            uint32_t& out_total) {
        (void)params; (void)out_matches; (void)out_total;
        return false;
    }

    // Optional GPU PBKDF2-HMAC-SHA512 batch derivation for BIP-39 seeds.
    // `passphrase_nfkd` must already be NFKD normalized. Returns false if
    // unsupported, if the passphrase is too long for the GPU salt block, or
    // on failure (caller falls back to CPU).
    virtual bool pbkdf2_batch(const std::vector<std::string>& phrases,
                              size_t off, size_t n,
                              const std::string& passphrase_nfkd,
                              unsigned char* out_seeds) {
        (void)phrases; (void)off; (void)n; (void)passphrase_nfkd; (void)out_seeds;
        return false;
    }

    // Optional GPU batched secp256k1 k*G scalar multiplication using the comb
    // table. Maps `n` 32-byte big-endian private keys to `n` 96-byte Jacobian
    // points (X||Y||Z, 32 BE bytes each). Returns false if unsupported/failed.
    virtual bool secp_scalarmult(const unsigned char* privs,
                                 size_t n,
                                 unsigned char* jac_out) {
        (void)privs; (void)n; (void)jac_out;
        return false;
    }

    virtual std::string device_name() const { return caps().name; }
};

BackendCaps select_backend(BackendKind kind);
bool backend_available(BackendKind kind);
std::unique_ptr<ComputeBackend> create_backend(BackendKind kind);

} // namespace bloodhound
