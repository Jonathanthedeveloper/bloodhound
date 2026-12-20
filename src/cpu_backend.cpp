#include "backend.h"
#include <cstring>
#include <openssl/sha.h>

namespace bloodhound {

BackendCaps cpu_caps();

namespace {

inline bool cpu_checksum_valid(const Params& p, uint64_t ctr,
                               const std::vector<uint16_t>& cand_words) {
    uint32_t m[8];
    for (int i = 0; i < 8; ++i) m[i] = p.base[i];
    uint32_t cs = p.checksum;
    for (uint32_t g = 0; g < p.nvar && g < 5; ++g) {
        uint32_t v;
        if (p.use_cand) {
            uint64_t fv = (ctr / p.cand_stride[g]) % (uint64_t)p.cand_n[g];
            v = (uint32_t)cand_words[p.cand_off[g] + fv];
        } else {
            v = (uint32_t)((ctr >> p.ctr_shift[g]) & 0x7ffull);
        }
        const FieldMap& fm = p.maps[g];
        uint32_t c0 = ((v >> fm.shr0) & fm.mask0) << fm.shl0;
        if (fm.w0 < 8) m[fm.w0] |= c0;
        uint32_t c1 = ((v >> fm.shr1) & fm.mask1) << fm.shl1;
        if (fm.w1 < 8) m[fm.w1] |= c1;
        cs |= v & p.var_cs_mask[g];
    }
    int ent_len = (p.cs_bits == 4) ? 16 : 32;
    unsigned char ent[32];
    for (int w = 0; w < ent_len / 4; ++w) {
        ent[w * 4 + 0] = (unsigned char)((m[w] >> 24) & 0xffu);
        ent[w * 4 + 1] = (unsigned char)((m[w] >> 16) & 0xffu);
        ent[w * 4 + 2] = (unsigned char)((m[w] >> 8) & 0xffu);
        ent[w * 4 + 3] = (unsigned char)(m[w] & 0xffu);
    }
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(ent, (size_t)ent_len, hash);
    uint32_t digest_cs = (p.cs_bits == 4) ? ((uint32_t)hash[0] >> 4) : (uint32_t)hash[0];
    return digest_cs == cs;
}

class CpuComputeBackend : public ComputeBackend {
public:
    CpuComputeBackend() : caps_(cpu_caps()) {}

    const BackendCaps& caps() const override { return caps_; }

    bool init_scan(const std::string& exe,
                   uint32_t grid_threads,
                   uint32_t tg_size,
                   uint64_t match_cap,
                   const std::vector<uint16_t>& cand_words) override {
        (void)exe; (void)grid_threads; (void)tg_size;
        cap_ = match_cap;
        cand_ = cand_words;
        return true;
    }

    bool scan_batch(const Params& params,
                    std::vector<uint64_t>& out_matches,
                    uint32_t& out_total) override {
        out_matches.clear();
        out_total = 0;
        const uint64_t max_store = (cap_ > 0) ? cap_ : params.max_matches;
        for (uint64_t i = 0; i < params.count; ++i) {
            uint64_t ctr = params.start + i;
            if (cpu_checksum_valid(params, ctr, cand_)) {
                if (out_total < max_store) out_matches.push_back(ctr);
                ++out_total;
            }
        }
        return true;
    }

    std::string device_name() const override { return "CPU"; }

private:
    BackendCaps caps_;
    uint64_t cap_ = 0;
    std::vector<uint16_t> cand_;
};

} // namespace

BackendCaps cpu_caps() {
    BackendCaps c;
    c.checksum_scan = true;
    c.pbkdf2 = false;     // host path uses mnemonic_to_seed directly
    c.secp256k1 = false;  // host path uses OpenSSL per-candidate derivation
    c.name = "cpu";
    return c;
}

std::unique_ptr<ComputeBackend> create_cpu_backend() {
    return std::make_unique<CpuComputeBackend>();
}

} // namespace bloodhound
