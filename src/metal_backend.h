#pragma once
#include "backend.h"
#include "bip39.h"
#include "core_types.h"
#include "util.h"
#include <string>
#include <vector>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>

#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#endif

namespace bloodhound {
bool metal_available();
BackendCaps metal_caps();
std::unique_ptr<ComputeBackend> create_metal_backend();
}

bool run_fe_selftest(const std::string &exe, int n);

#if defined(__APPLE__) && defined(BLOODHOUND_USE_METAL) && BLOODHOUND_USE_METAL
id<MTLLibrary> load_secp_library(id<MTLDevice> device, const std::string &exe);

// GPU batched secp256k1 k*G: a reusable Metal context that maps N private keys
// (32 big-endian bytes each) to N Jacobian points (96 bytes each).
struct GpuSecp {
    id<MTLDevice> device = nil;
    id<MTLComputePipelineState> pso = nil;
    id<MTLCommandQueue> queue = nil;
    id<MTLBuffer> sbuf = nil, obuf = nil, cbuf = nil, tbuf = nil;
    size_t cap = 0;
    NSUInteger tg = 256;

    bool init(const std::string &exe) {
        device = MTLCreateSystemDefaultDevice();
        if (!device) { std::cerr << "No Metal device\n"; return false; }
        id<MTLLibrary> lib = load_secp_library(device, exe);
        if (!lib) return false;
        id<MTLFunction> fn = [lib newFunctionWithName:@"secp_pub_comb_kernel"];
        if (!fn) { std::cerr << "secp_pub_comb_kernel not found\n"; return false; }
        NSError *err = nil;
        pso = [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pso) { std::cerr << "secp pipeline error\n"; return false; }
        queue = [device newCommandQueue];
        tg = std::min<NSUInteger>(256, pso.maxTotalThreadsPerThreadgroup);
        cbuf = [device newBufferWithLength:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        std::vector<unsigned char> tbl = build_comb_table();
        tbuf = [device newBufferWithLength:tbl.size() options:MTLResourceStorageModeShared];
        memcpy([tbuf contents], tbl.data(), tbl.size());
        return true;
    }
    void ensure(size_t n) {
        if (n <= cap) return;
        if (sbuf) secure_wipe([sbuf contents], cap * 32);
        if (obuf) secure_wipe([obuf contents], cap * 96);
        cap = n;
        sbuf = [device newBufferWithLength:cap * 32 options:MTLResourceStorageModeShared];
        obuf = [device newBufferWithLength:cap * 96 options:MTLResourceStorageModeShared];
    }
    bool scalarmult(const unsigned char *privs, size_t n, unsigned char *jac_out) {
        ensure(n);
        memcpy([sbuf contents], privs, n * 32);
        uint32_t cnt = (uint32_t)n;
        memcpy([cbuf contents], &cnt, sizeof(cnt));
        id<MTLCommandBuffer> cb = [queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:sbuf offset:0 atIndex:0];
        [enc setBuffer:obuf offset:0 atIndex:1];
        [enc setBuffer:cbuf offset:0 atIndex:2];
        [enc setBuffer:tbuf offset:0 atIndex:3];
        NSUInteger ng = (n + tg - 1) / tg;
        [enc dispatchThreadgroups:MTLSizeMake(ng, 1, 1) threadsPerThreadgroup:MTLSizeMake(tg, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        bool ok = ([cb status] != MTLCommandBufferStatusError);
        if (ok) memcpy(jac_out, [obuf contents], n * 96);
        secure_wipe([sbuf contents], n * 32);
        secure_wipe([obuf contents], n * 96);
        return ok;
    }
};

// GPU PBKDF2-HMAC-SHA512 context (bip39_seed_kernel from sha256_scan.metal),
// used to offload a share of each window's seed derivation to the GPU while the
// CPU cores derive the rest in parallel. begin() dispatches asynchronously so
// the caller can run CPU PBKDF2 concurrently, then wait_copy() collects seeds.
struct GpuPbkdf2 {
    id<MTLDevice> device = nil;
    id<MTLComputePipelineState> pso = nil;
    id<MTLCommandQueue> queue = nil;
    id<MTLBuffer> pwbuf = nil, seedbuf = nil, spbuf = nil;
    id<MTLCommandBuffer> cb = nil;
    size_t cap = 0, pending = 0;

    bool init(const std::string &exe) {
        device = MTLCreateSystemDefaultDevice();
        if (!device) { std::cerr << "No Metal device\n"; return false; }
        std::string path = find_asset_path(exe, "sha256_scan.metal");
        if (path.empty()) { std::cerr << "Cannot open sha256_scan.metal (looked next to executable and in src/)\n"; return false; }
        std::ifstream kf(path);
        if (!kf) { std::cerr << "Cannot open " << path << "\n"; return false; }
        std::string src((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
        NSError *e = nil;
        MTLCompileOptions *copts = [[MTLCompileOptions alloc] init];
        copts.mathMode = MTLMathModeFast;
        id<MTLLibrary> lib = [device newLibraryWithSource:[NSString stringWithUTF8String:src.c_str()]
                                                  options:copts error:&e];
        if (!lib) { std::cerr << "Failed to compile sha256_scan.metal: "
                              << (e ? [[e localizedDescription] UTF8String] : "unknown") << "\n"; return false; }
        id<MTLFunction> fn = [lib newFunctionWithName:@"bip39_seed_kernel"];
        if (!fn) { std::cerr << "bip39_seed_kernel not found\n"; return false; }
        pso = [device newComputePipelineStateWithFunction:fn error:&e];
        if (!pso) { std::cerr << "PBKDF2 pipeline error\n"; return false; }
        queue = [device newCommandQueue];
        spbuf = [device newBufferWithLength:sizeof(SeedParams) options:MTLResourceStorageModeShared];
        return true;
    }
    void ensure(size_t n) {
        if (n <= cap) return;
        if (pwbuf) secure_wipe([pwbuf contents], cap * SEED_STRIDE);
        if (seedbuf) secure_wipe([seedbuf contents], cap * 64);
        cap = n;
        pwbuf = [device newBufferWithLength:cap * SEED_STRIDE options:MTLResourceStorageModeShared];
        seedbuf = [device newBufferWithLength:cap * 64 options:MTLResourceStorageModeShared];
    }
    // Dispatch PBKDF2 for phrases[off .. off+n) asynchronously.
    bool begin(const std::vector<std::string> &phrases, size_t off, size_t n,
               const std::string &passphrase_nfkd) {
        ensure(n);
        pending = n;
        if (n == 0) return true;
        SeedParams sp;
        memset(&sp, 0, sizeof(sp));
        sp.stride = (uint32_t)SEED_STRIDE;
        sp.base = 0;
        sp.count = (uint32_t)n;
        if (!seed_params_set_salt(sp, passphrase_nfkd)) {
            secure_wipe(&sp, sizeof(sp));
            return false;
        }
        unsigned char *pw = (unsigned char *)[pwbuf contents];
        for (size_t i = 0; i < n; ++i) {
            const std::string &ph = phrases[off + i];
            uint16_t len = (uint16_t)std::min<size_t>(ph.size(), SEED_STRIDE - 2);
            unsigned char *rec = pw + i * SEED_STRIDE;
            rec[0] = (unsigned char)(len & 0xff);
            rec[1] = (unsigned char)(len >> 8);
            memcpy(rec + 2, ph.data(), len);
        }
        memcpy([spbuf contents], &sp, sizeof(sp));
        secure_wipe(&sp, sizeof(sp));
        cb = [queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pso];
        [enc setBuffer:pwbuf offset:0 atIndex:0];
        [enc setBuffer:spbuf offset:0 atIndex:1];
        [enc setBuffer:seedbuf offset:0 atIndex:2];
        NSUInteger ng = (n + SEED_TG - 1) / SEED_TG;
        [enc dispatchThreadgroups:MTLSizeMake(ng, 1, 1) threadsPerThreadgroup:MTLSizeMake(SEED_TG, 1, 1)];
        [enc endEncoding];
        [cb commit];
        return true;
    }
    // Wait for the dispatch and copy its `pending` seeds (64 bytes each) to out.
    bool wait_copy(unsigned char *out) {
        if (pending == 0) return true;
        [cb waitUntilCompleted];
        bool ok = ([cb status] != MTLCommandBufferStatusError);
        if (ok) memcpy(out, [seedbuf contents], pending * 64);
        if (pwbuf) secure_wipe([pwbuf contents], cap * SEED_STRIDE);
        if (seedbuf) secure_wipe([seedbuf contents], cap * 64);
        if (spbuf) secure_wipe([spbuf contents], sizeof(SeedParams));
        pending = 0;
        return ok;
    }
};


#endif
