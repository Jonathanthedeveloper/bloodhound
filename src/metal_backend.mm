#include "backend.h"
#include "metal_backend.h"
#include "util.h"

#ifndef BLOODHOUND_USE_METAL
  #if defined(__APPLE__)
    #define BLOODHOUND_USE_METAL 1
  #else
    #define BLOODHOUND_USE_METAL 0
  #endif
#endif
#if BLOODHOUND_USE_METAL
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#define BLOODHOUND_HAS_METAL 1
#else
#define BLOODHOUND_HAS_METAL 0
#endif

#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <random>
#include <string>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#if BLOODHOUND_HAS_METAL
id<MTLLibrary> load_secp_library(id<MTLDevice> device, const std::string &exe) {
    std::string path = find_asset_path(exe, "secp256k1.metal");
    if (path.empty()) { std::cerr << "Cannot open secp256k1.metal (looked next to executable and in src/)\n"; return nil; }
    std::ifstream kf(path);
    if (!kf) { std::cerr << "Cannot open " << path << "\n"; return nil; }
    std::string src((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
    NSError *err = nil;
    MTLCompileOptions *copts = [[MTLCompileOptions alloc] init];
    id<MTLLibrary> lib = [device newLibraryWithSource:[NSString stringWithUTF8String:src.c_str()]
                                              options:copts error:&err];
    if (!lib) {
        std::cerr << "Failed to compile secp256k1.metal: "
                  << (err ? [[err localizedDescription] UTF8String] : "unknown") << "\n";
    }
    return lib;
}

// Validate GPU field arithmetic (a^2 mod p, 3a mod p) against OpenSSL BN.
bool run_fe_selftest(const std::string &exe, int n) {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) { std::cerr << "No Metal device\n"; return false; }
        id<MTLLibrary> lib = load_secp_library(device, exe);
        if (!lib) return false;
        id<MTLFunction> fn = [lib newFunctionWithName:@"fe_test_kernel"];
        if (!fn) { std::cerr << "fe_test_kernel not found\n"; return false; }
        NSError *err = nil;
        id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pso) { std::cerr << "pipeline error\n"; return false; }
        id<MTLCommandQueue> queue = [device newCommandQueue];
        if (n < 1) n = 1;
        std::vector<unsigned char> in((size_t)n * 32);
        std::mt19937_64 rng(0xFEE1DEADULL);
        for (auto &b : in) b = (unsigned char)(rng() & 0xff);
        id<MTLBuffer> ibuf = [device newBufferWithLength:in.size() options:MTLResourceStorageModeShared];
        memcpy([ibuf contents], in.data(), in.size());
        id<MTLBuffer> obuf = [device newBufferWithLength:(size_t)n * 64 options:MTLResourceStorageModeShared];
        uint32_t cnt = (uint32_t)n;
        id<MTLBuffer> cbuf = [device newBufferWithLength:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        memcpy([cbuf contents], &cnt, sizeof(cnt));
        id<MTLCommandBuffer> cb = [queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:ibuf offset:0 atIndex:0];
        [enc setBuffer:obuf offset:0 atIndex:1];
        [enc setBuffer:cbuf offset:0 atIndex:2];
        NSUInteger tg = std::min<NSUInteger>(256, pso.maxTotalThreadsPerThreadgroup);
        [enc dispatchThreadgroups:MTLSizeMake((n + tg - 1) / tg, 1, 1)
              threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        [enc endEncoding]; [cb commit]; [cb waitUntilCompleted];

        // secp256k1 p
        BIGNUM *p = nullptr;
        BN_hex2bn(&p, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
        BN_CTX *ctx = BN_CTX_new();
        const unsigned char *gpu = (const unsigned char *)[obuf contents];
        int bad = 0;
        for (int i = 0; i < n; ++i) {
            BIGNUM *a = BN_bin2bn(in.data() + (size_t)i * 32, 32, nullptr);
            BN_mod(a, a, p, ctx);
            BIGNUM *sq = BN_new(); BN_mod_sqr(sq, a, p, ctx);
            BIGNUM *t3 = BN_new(); BIGNUM *gx = nullptr;
            BN_hex2bn(&gx, "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
            BN_mod_mul(t3, a, gx, p, ctx);
            unsigned char esq[32], et3[32];
            BN_bn2binpad(sq, esq, 32); BN_bn2binpad(t3, et3, 32);
            if (memcmp(esq, gpu + (size_t)i * 64, 32) != 0 ||
                memcmp(et3, gpu + (size_t)i * 64 + 32, 32) != 0) {
                if (bad < 3) {
                    std::cerr << "FE MISMATCH at " << i
                              << "\n  cpu sqr=" << hex32(esq, 32)
                              << "\n  gpu sqr=" << hex32(gpu + (size_t)i * 64, 32)
                              << "\n  cpu 3a =" << hex32(et3, 32)
                              << "\n  gpu 3a =" << hex32(gpu + (size_t)i * 64 + 32, 32) << "\n";
                }
                ++bad;
            }
            BN_free(a); BN_free(sq); BN_free(t3); BN_free(gx);
        }
        BN_free(p); BN_CTX_free(ctx);
        if (bad == 0) { std::cout << "fe-selftest: PASS (" << n << " field ops match OpenSSL)\n"; return true; }
        std::cerr << "fe-selftest: FAIL (" << bad << "/" << n << ")\n";
        return false;
    }
}


bool run_secp_selftest(const std::string &exe, int n) {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) { std::cerr << "No Metal device\n"; return false; }
        id<MTLLibrary> lib = load_secp_library(device, exe);
        if (!lib) return false;
        id<MTLFunction> fn = [lib newFunctionWithName:@"secp_pub_comb_kernel"];
        if (!fn) { std::cerr << "secp_pub_comb_kernel not found\n"; return false; }
        NSError *err = nil;
        id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pso) { std::cerr << "pipeline error\n"; return false; }
        id<MTLCommandQueue> queue = [device newCommandQueue];
        std::vector<unsigned char> tbl = build_comb_table();
        id<MTLBuffer> tbuf = [device newBufferWithLength:tbl.size() options:MTLResourceStorageModeShared];
        memcpy([tbuf contents], tbl.data(), tbl.size());

        if (n < 2) n = 2;
        std::vector<unsigned char> scalars((size_t)n * 32, 0);
        std::mt19937_64 rng(0xB100D5EEDULL);
        // k = 1 and k = 2 as known vectors.
        scalars[31] = 1;
        scalars[63] = 2;
        for (int i = 2; i < n; ++i) {
            unsigned char *s = scalars.data() + (size_t)i * 32;
            for (int b = 1; b < 32; ++b) s[b] = (unsigned char)(rng() & 0xff); // s[0]=0 -> < n, nonzero
            if (s[31] == 0 && i % 3 == 0) s[31] = 1;
        }
        id<MTLBuffer> sbuf = [device newBufferWithLength:scalars.size() options:MTLResourceStorageModeShared];
        memcpy([sbuf contents], scalars.data(), scalars.size());
        id<MTLBuffer> obuf = [device newBufferWithLength:(size_t)n * 96 options:MTLResourceStorageModeShared];
        uint32_t cnt = (uint32_t)n;
        id<MTLBuffer> cbuf = [device newBufferWithLength:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        memcpy([cbuf contents], &cnt, sizeof(cnt));

        auto gpu_t0 = std::chrono::steady_clock::now();
        id<MTLCommandBuffer> cb = [queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:sbuf offset:0 atIndex:0];
        [enc setBuffer:obuf offset:0 atIndex:1];
        [enc setBuffer:cbuf offset:0 atIndex:2];
        [enc setBuffer:tbuf offset:0 atIndex:3];
        NSUInteger tg = std::min<NSUInteger>(256, pso.maxTotalThreadsPerThreadgroup);
        NSUInteger ng = (n + tg - 1) / tg;
        [enc dispatchThreadgroups:MTLSizeMake(ng, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if ([cb status] == MTLCommandBufferStatusError) { std::cerr << "GPU error\n"; return false; }
        double gpu_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - gpu_t0).count();
        std::cerr << "  GPU k*G: " << n << " in " << gpu_s << "s = "
                  << (n / gpu_s / 1000.0) << " k/s\n";
        {
            auto c0 = std::chrono::steady_clock::now();
            unsigned char tmp[65]; size_t tl = 0;
            for (int i = 0; i < n; ++i) secp_pubkey(scalars.data() + (size_t)i * 32, tmp, sizeof(tmp), tl, false);
            double cs = std::chrono::duration<double>(std::chrono::steady_clock::now() - c0).count();
            std::cerr << "  CPU k*G (1 core, OpenSSL): " << n << " in " << cs << "s = "
                      << (n / cs / 1000.0) << " k/s\n";
        }

        BIGNUM *p = nullptr;
        BN_hex2bn(&p, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
        BN_CTX *bctx = BN_CTX_new();
        const unsigned char *gpu = (const unsigned char *)[obuf contents];
        int mismatches = 0;
        for (int i = 0; i < n; ++i) {
            unsigned char expect[65]; size_t elen = 0;
            if (!secp_pubkey(scalars.data() + (size_t)i * 32, expect, sizeof(expect), elen, false) || elen != 65) {
                std::cerr << "CPU pubkey failed at " << i << "\n"; return false;
            }
            // Convert GPU Jacobian (X,Y,Z) to affine on the CPU.
            const unsigned char *g = gpu + (size_t)i * 96;
            unsigned char gx[32] = {0}, gy[32] = {0};
            BIGNUM *X = BN_bin2bn(g, 32, nullptr), *Y = BN_bin2bn(g + 32, 32, nullptr), *Z = BN_bin2bn(g + 64, 32, nullptr);
            if (!BN_is_zero(Z)) {
                BIGNUM *zi = BN_new(), *zi2 = BN_new(), *zi3 = BN_new(), *ax = BN_new(), *ay = BN_new();
                BN_mod_inverse(zi, Z, p, bctx); BN_mod_sqr(zi2, zi, p, bctx); BN_mod_mul(zi3, zi2, zi, p, bctx);
                BN_mod_mul(ax, X, zi2, p, bctx); BN_mod_mul(ay, Y, zi3, p, bctx);
                BN_bn2binpad(ax, gx, 32); BN_bn2binpad(ay, gy, 32);
                BN_free(zi); BN_free(zi2); BN_free(zi3); BN_free(ax); BN_free(ay);
            }
            BN_free(X); BN_free(Y); BN_free(Z);
            if (memcmp(expect + 1, gx, 32) != 0 || memcmp(expect + 33, gy, 32) != 0) {
                if (mismatches < 3) {
                    std::cerr << "MISMATCH at scalar " << i
                              << "\n  cpu X=" << hex32(expect + 1, 32) << "  Y=" << hex32(expect + 33, 32)
                              << "\n  gpu X=" << hex32(gx, 32) << "  Y=" << hex32(gy, 32) << "\n";
                }
                ++mismatches;
            }
        }
        BN_free(p); BN_CTX_free(bctx);
        if (mismatches == 0) {
            std::cout << "secp-selftest: PASS (" << n << " scalars match OpenSSL)\n";
            return true;
        }
        std::cerr << "secp-selftest: FAIL (" << mismatches << "/" << n << " mismatched)\n";
        return false;
    }
}

// Batched secp256k1 address derivation for a chunk of `n` seeds along one path.
// BIP32 CKD (HMAC-SHA512) and affine conversion run on the CPU in parallel; all
// EC scalar multiplies (non-hardened parent pubkeys + final pubkey) are batched
// onto the GPU. Fills out_addr[i] with each candidate's address ("" on failure).
bool gpu_secp_addresses(GpuSecp &gpu, const unsigned char *seeds, size_t n,
                               const std::vector<PathStep> &path, ChainKind chain,
                               AddrType addr_type, unsigned nthreads,
                               std::vector<std::string> &out_addr) {
    std::vector<unsigned char> priv(n * 32), cc(n * 32), jac(n * 96);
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
                    if (!bip32_ckd(&priv[i * 32], &cc[i * 32], step.index, true, nk, nch)) { okv[i] = 0; continue; }
                    memcpy(&priv[i * 32], nk, 32); memcpy(&cc[i * 32], nch, 32);
                }
            });
        } else {
            if (!gpu.scalarmult(priv.data(), n, jac.data())) return false;
            parallel_for(n, nthreads, [&](size_t a, size_t b) {
                for (size_t i = a; i < b; ++i) {
                    if (!okv[i]) continue;
                    unsigned char X[32], Y[32];
                    if (!jac_to_affine(&jac[i * 96], X, Y)) { okv[i] = 0; continue; }
                    unsigned char cpub[33];
                    cpub[0] = (unsigned char)(0x02 | (Y[31] & 1));
                    memcpy(cpub + 1, X, 32);
                    unsigned char nk[32], nch[32];
                    if (!bip32_ckd_pub(&priv[i * 32], &cc[i * 32], step.index, cpub, nk, nch)) { okv[i] = 0; continue; }
                    memcpy(&priv[i * 32], nk, 32); memcpy(&cc[i * 32], nch, 32);
                }
            });
        }
    }
    if (!gpu.scalarmult(priv.data(), n, jac.data())) return false;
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


#endif


namespace bloodhound {

#if BLOODHOUND_HAS_METAL
namespace {
class MetalComputeBackend : public ComputeBackend {
public:
    MetalComputeBackend() : caps_(metal_caps()) {}

    const BackendCaps& caps() const override { return caps_; }

    bool init_scan(const std::string& exe,
                   uint32_t grid_threads,
                   uint32_t tg_size,
                   uint64_t match_cap,
                   const std::vector<uint16_t>& cand_words) override {
        @autoreleasepool {
            device_ = MTLCreateSystemDefaultDevice();
            if (!device_) { std::cerr << "No Metal device available\n"; return false; }
            std::string path = find_asset_path(exe, "sha256_scan.metal");
            if (path.empty()) { std::cerr << "Cannot open sha256_scan.metal\n"; return false; }
            std::ifstream kf(path);
            if (!kf) return false;
            std::string ksrc((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
            NSError *err = nil;
            MTLCompileOptions *copts = [[MTLCompileOptions alloc] init];
            copts.mathMode = MTLMathModeFast;
            id<MTLLibrary> lib = [device_ newLibraryWithSource:[NSString stringWithUTF8String:ksrc.c_str()]
                                                       options:copts error:&err];
            if (!lib) {
                std::cerr << "Failed to compile " << path << ": "
                          << (err ? [[err localizedDescription] UTF8String] : "unknown") << "\n";
                return false;
            }
            id<MTLFunction> fn = [lib newFunctionWithName:@"scan_generic_kernel"];
            if (!fn) return false;
            pso_ = [device_ newComputePipelineStateWithFunction:fn error:&err];
            if (!pso_) return false;
            queue_ = [device_ newCommandQueue];
            if (!queue_) return false;
            cap_ = std::max<uint64_t>(256, match_cap);
            params_buf_ = [device_ newBufferWithLength:sizeof(Params) options:MTLResourceStorageModeShared];
            count_buf_ = [device_ newBufferWithLength:sizeof(uint32_t) options:MTLResourceStorageModeShared];
            match_buf_ = [device_ newBufferWithLength:(size_t)cap_ * sizeof(uint64_t) options:MTLResourceStorageModeShared];
            size_t cc = std::max<size_t>(1, cand_words.size());
            cand_buf_ = [device_ newBufferWithLength:cc * sizeof(uint16_t) options:MTLResourceStorageModeShared];
            if (!cand_words.empty())
                memcpy([cand_buf_ contents], cand_words.data(), cand_words.size() * sizeof(uint16_t));
            tg_ = std::min<uint32_t>(tg_size > 0 ? tg_size : 256, (uint32_t)pso_.maxTotalThreadsPerThreadgroup);
            grid_ = std::max<uint32_t>(grid_threads > 0 ? grid_threads : 262144, tg_);
            grid_ = (grid_ / tg_) * tg_;
            return true;
        }
    }

    bool scan_batch(const Params& params,
                    std::vector<uint64_t>& out_matches,
                    uint32_t& out_total) override {
        @autoreleasepool {
            Params p = params;
            p.max_matches = (uint32_t)cap_;
            memcpy([params_buf_ contents], &p, sizeof(p));
            uint32_t zero = 0;
            memcpy([count_buf_ contents], &zero, sizeof(zero));
            id<MTLCommandBuffer> cb = [queue_ commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:pso_];
            [enc setBuffer:params_buf_ offset:0 atIndex:0];
            [enc setBuffer:count_buf_ offset:0 atIndex:1];
            [enc setBuffer:match_buf_ offset:0 atIndex:2];
            [enc setBuffer:cand_buf_ offset:0 atIndex:3];
            [enc dispatchThreadgroups:MTLSizeMake(grid_ / tg_, 1, 1)
                threadsPerThreadgroup:MTLSizeMake(tg_, 1, 1)];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];
            if ([cb status] == MTLCommandBufferStatusError) return false;
            out_total = *(const uint32_t*)[count_buf_ contents];
            uint32_t take = std::min<uint32_t>(out_total, (uint32_t)cap_);
            const uint64_t* raw = (const uint64_t*)[match_buf_ contents];
            out_matches.assign(raw, raw + take);
            return true;
        }
    }

    std::string device_name() const override {
        if (device_) return [[device_ name] UTF8String];
        return "Metal";
    }

private:
    BackendCaps caps_;
    id<MTLDevice> device_ = nil;
    id<MTLComputePipelineState> pso_ = nil;
    id<MTLCommandQueue> queue_ = nil;
    id<MTLBuffer> params_buf_ = nil;
    id<MTLBuffer> count_buf_ = nil;
    id<MTLBuffer> match_buf_ = nil;
    id<MTLBuffer> cand_buf_ = nil;
    uint64_t cap_ = 0;
    uint32_t grid_ = 0;
    uint32_t tg_ = 256;
};
} // namespace
#endif

bool metal_available() {
#if BLOODHOUND_HAS_METAL
    return MTLCreateSystemDefaultDevice() != nil;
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
std::unique_ptr<ComputeBackend> create_metal_backend() {
#if BLOODHOUND_HAS_METAL
    return std::make_unique<MetalComputeBackend>();
#else
    return nullptr;
#endif
}
} // namespace bloodhound
