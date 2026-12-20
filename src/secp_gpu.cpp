#include "secp_gpu.h"
#include "backend.h"
#include "security.h"
#include "util.h"

#include <cstdint>
#include <cstring>
#include <iostream>
#include <random>

bool gpu_secp_addresses(bloodhound::ComputeBackend &backend,
                        const unsigned char *seeds, size_t n,
                        const std::vector<PathStep> &path, ChainKind chain,
                        AddrType addr_type, unsigned nthreads,
                        std::vector<std::string> &out_addr) {
    if (n == 0) { out_addr.clear(); return true; }
    if (!backend.caps().secp256k1) return false;

    std::vector<unsigned char> priv(n * 32), cc(n * 32), jac(n * 96);
    ScopedSecretBytes priv_guard(priv.data(), priv.size());
    ScopedSecretBytes cc_guard(cc.data(), cc.size());
    std::vector<uint8_t> okv(n, 1);
    parallel_for(n, nthreads, [&](size_t a, size_t b) {
        for (size_t i = a; i < b; ++i)
            if (!bip32_master(seeds + i * 64, &priv[i * 32], &cc[i * 32])) okv[i] = 0;
    });
    for (const auto &step : path) {
        if (step.hardened) {
            parallel_for(n, nthreads, [&](size_t a, size_t b) {
                for (size_t i = a; i < b; ++i) {
                    if (!okv[i]) continue;
                    unsigned char nk[32], nch[32];
                    ScopedSecretBytes nk_guard(nk, sizeof(nk));
                    ScopedSecretBytes nch_guard(nch, sizeof(nch));
                    if (!bip32_ckd(&priv[i * 32], &cc[i * 32], step.index, true, nk, nch)) {
                        okv[i] = 0; continue;
                    }
                    memcpy(&priv[i * 32], nk, 32); memcpy(&cc[i * 32], nch, 32);
                }
            });
        } else {
            if (!backend.secp_scalarmult(priv.data(), n, jac.data())) return false;
            parallel_for(n, nthreads, [&](size_t a, size_t b) {
                for (size_t i = a; i < b; ++i) {
                    if (!okv[i]) continue;
                    unsigned char X[32], Y[32];
                    if (!jac_to_affine(&jac[i * 96], X, Y)) { okv[i] = 0; continue; }
                    unsigned char cpub[33];
                    cpub[0] = (unsigned char)(0x02 | (Y[31] & 1));
                    memcpy(cpub + 1, X, 32);
                    unsigned char nk[32], nch[32];
                    ScopedSecretBytes nk_guard(nk, sizeof(nk));
                    ScopedSecretBytes nch_guard(nch, sizeof(nch));
                    if (!bip32_ckd_pub(&priv[i * 32], &cc[i * 32], step.index, cpub, nk, nch)) {
                        okv[i] = 0; continue;
                    }
                    memcpy(&priv[i * 32], nk, 32); memcpy(&cc[i * 32], nch, 32);
                }
            });
        }
    }
    if (!backend.secp_scalarmult(priv.data(), n, jac.data())) return false;
    out_addr.assign(n, std::string());
    parallel_for(n, nthreads, [&](size_t a, size_t b) {
        for (size_t i = a; i < b; ++i) {
            if (!okv[i]) continue;
            unsigned char X[32], Y[32];
            if (!jac_to_affine(&jac[i * 96], X, Y)) continue;
            DerivedResult d;
            if (secp_address_from_pub(chain, addr_type, X, Y, d)) out_addr[i] = d.address;
        }
    });
    return true;
}

bool run_backend_secp_selftest(const std::string &exe,
                               const std::string &backend_name,
                               int n) {
    auto kind = bloodhound::parse_backend(backend_name);
    if (kind != bloodhound::BackendKind::Auto && !bloodhound::backend_available(kind)) {
        std::cerr << "Backend '" << backend_name << "' is not available in this build.\n";
        return false;
    }
    auto caps = bloodhound::select_backend(kind);
    if (!caps.secp256k1) {
        std::cerr << "Backend '" << caps.name << "' has no secp256k1 GPU acceleration.\n";
        return false;
    }
    auto backend = bloodhound::create_backend(kind);
    if (!backend) {
        std::cerr << "Failed to create backend '" << backend_name << "'\n";
        return false;
    }
    if (!backend->init_scan(exe, 0, 0, 256, {})) {
        std::cerr << "Failed to initialize backend '" << caps.name << "'\n";
        return false;
    }
    if (n < 2) n = 2;
    std::vector<unsigned char> scalars((size_t)n * 32, 0);
    std::mt19937_64 rng(0xB100D5EEDULL);
    scalars[31] = 1;
    scalars[63] = 2;
    for (int i = 2; i < n; ++i) {
        unsigned char *s = scalars.data() + (size_t)i * 32;
        for (int b = 0; b < 32; ++b) s[b] = (unsigned char)(rng() & 0xff);
        if (s[31] == 0) s[31] = 1; // nonzero scalar
    }
    std::vector<unsigned char> jac((size_t)n * 96);
    if (!backend->secp_scalarmult(scalars.data(), (size_t)n, jac.data())) {
        std::cerr << "Backend '" << caps.name << "' secp_scalarmult failed\n";
        return false;
    }
    int mismatches = 0;
    for (int i = 0; i < n; ++i) {
        unsigned char expect[65]; size_t elen = 0;
        if (!secp_pubkey(scalars.data() + (size_t)i * 32, expect, sizeof(expect), elen, false) ||
            elen != 65) {
            std::cerr << "CPU pubkey failed at " << i << "\n";
            return false;
        }
        unsigned char gx[32], gy[32];
        if (!jac_to_affine(jac.data() + (size_t)i * 96, gx, gy)) {
            ++mismatches;
            if (mismatches < 3) std::cerr << "Infinity point at scalar " << i << "\n";
            continue;
        }
        if (memcmp(expect + 1, gx, 32) != 0 || memcmp(expect + 33, gy, 32) != 0) {
            if (mismatches < 3) {
                std::cerr << "MISMATCH at scalar " << i
                          << "\n  cpu X=" << hex32(expect + 1, 32)
                          << "  Y=" << hex32(expect + 33, 32)
                          << "\n  gpu X=" << hex32(gx, 32)
                          << "  Y=" << hex32(gy, 32) << "\n";
            }
            ++mismatches;
        }
    }
    if (mismatches == 0) {
        std::cout << "secp-selftest: PASS (" << n << " scalars match OpenSSL via "
                  << caps.name << ")\n";
        return true;
    }
    std::cerr << "secp-selftest: FAIL (" << mismatches << "/" << n << " mismatched)\n";
    return false;
}
