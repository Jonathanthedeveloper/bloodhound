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
            exe_ = exe;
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

    bool pbkdf2_batch(const std::vector<std::string>& phrases,
                      size_t off, size_t n,
                      const std::string& passphrase_nfkd,
                      unsigned char* out_seeds) override {
        if (n == 0) return true;
        @autoreleasepool {
            if (!gpu_pbk_.pso && !gpu_pbk_.init(exe_.empty() ? "bloodhound" : exe_))
                return false;
            if (!gpu_pbk_.begin(phrases, off, n, passphrase_nfkd)) return false;
            return gpu_pbk_.wait_copy(out_seeds);
        }
    }

    bool secp_scalarmult(const unsigned char* privs,
                         size_t n,
                         unsigned char* jac_out) override {
        if (n == 0) return true;
        @autoreleasepool {
            if (!gpu_secp_.pso && !gpu_secp_.init(exe_.empty() ? "bloodhound" : exe_))
                return false;
            return gpu_secp_.scalarmult(privs, n, jac_out);
        }
    }

    std::string device_name() const override {
        if (device_) return [[device_ name] UTF8String];
        return "Metal";
    }

private:
    BackendCaps caps_;
    GpuSecp gpu_secp_;
    GpuPbkdf2 gpu_pbk_;
    std::string exe_;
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
