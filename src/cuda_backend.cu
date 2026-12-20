#include "cuda_backend.h"
#include "bip39.h"
#include "util.h"

#ifndef BLOODHOUND_USE_CUDA
  #define BLOODHOUND_USE_CUDA 0
#endif

#if BLOODHOUND_USE_CUDA && defined(__CUDACC__)
#include <cuda_runtime.h>
#include <algorithm>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace bloodhound {
namespace {

__constant__ uint32_t K256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

__constant__ uint64_t K512[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

__constant__ uint64_t IV512[8] = {
    0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
};

__device__ __forceinline__ uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
__device__ __forceinline__ uint32_t ch32(uint32_t x, uint32_t y, uint32_t z) { return z ^ (x & (y ^ z)); }
__device__ __forceinline__ uint32_t maj32(uint32_t x, uint32_t y, uint32_t z) { return (x & y) | (z & (x | y)); }
__device__ __forceinline__ uint32_t bsig0(uint32_t x) { return rotr32(x, 2u) ^ rotr32(x, 13u) ^ rotr32(x, 22u); }
__device__ __forceinline__ uint32_t bsig1(uint32_t x) { return rotr32(x, 6u) ^ rotr32(x, 11u) ^ rotr32(x, 25u); }
__device__ __forceinline__ uint32_t ssig0(uint32_t x) { return rotr32(x, 7u) ^ rotr32(x, 18u) ^ (x >> 3u); }
__device__ __forceinline__ uint32_t ssig1(uint32_t x) { return rotr32(x, 17u) ^ rotr32(x, 19u) ^ (x >> 10u); }

__device__ __forceinline__ bool checksum_ok(
    uint32_t m0, uint32_t m1, uint32_t m2, uint32_t m3,
    uint32_t m4, uint32_t m5, uint32_t m6, uint32_t m7,
    uint32_t expected, uint32_t cs_bits)
{
    bool is12 = (cs_bits == 4u);
    uint32_t w[16];
    w[0] = m0; w[1] = m1; w[2] = m2; w[3] = m3;
    if (is12) {
        w[4] = 0x80000000u; w[5] = 0u; w[6] = 0u; w[7] = 0u; w[8] = 0u;
    } else {
        w[4] = m4; w[5] = m5; w[6] = m6; w[7] = m7; w[8] = 0x80000000u;
    }
    w[9] = 0u; w[10] = 0u; w[11] = 0u; w[12] = 0u; w[13] = 0u; w[14] = 0u;
    w[15] = is12 ? 0x00000080u : 0x00000100u;

    uint32_t a = 0x6a09e667u, b = 0xbb67ae85u, c = 0x3c6ef372u, d = 0xa54ff53au;
    uint32_t e = 0x510e527fu, f = 0x9b05688cu, g = 0x1f83d9abu, h = 0x5be0cd19u;

    #pragma unroll
    for (uint32_t i = 0; i < 64u; ++i) {
        uint32_t wi;
        if (i < 16u) wi = w[i];
        else {
            uint32_t x = w[(i + 1u) & 15u];
            uint32_t y = w[(i + 14u) & 15u];
            wi = w[i & 15u] + ssig0(x) + w[(i + 9u) & 15u] + ssig1(y);
            w[i & 15u] = wi;
        }
        uint32_t t1 = h + bsig1(e) + ch32(e, f, g) + K256[i] + wi;
        uint32_t t2 = bsig0(a) + maj32(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    uint32_t h0 = a + 0x6a09e667u;
    uint32_t digest_cs = is12 ? (h0 >> 28u) : (h0 >> 24u);
    return digest_cs == expected;
}

__device__ __forceinline__ void or_entropy_word(uint32_t m[8], uint32_t idx, uint32_t val) {
    if (idx < 8u) m[idx] |= val;
}

__global__ void scan_generic_kernel(
    Params p,
    uint32_t* match_count,
    uint64_t* matches,
    const uint16_t* cand)
{
    uint64_t gid = (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
    uint64_t grid_size = (uint64_t)gridDim.x * blockDim.x;
    uint64_t start = p.start;
    uint64_t end = start + p.count;

    for (uint64_t ctr = start + gid; ctr < end; ctr += grid_size) {
        uint32_t m[8] = {
            p.base[0], p.base[1], p.base[2], p.base[3],
            p.base[4], p.base[5], p.base[6], p.base[7]
        };
        uint32_t cs = p.checksum;
        for (uint32_t g = 0; g < 5u; ++g) {
            if (g >= p.nvar) break;
            uint32_t v;
            if (p.use_cand) {
                uint32_t fv = (uint32_t)((ctr / p.cand_stride[g]) % (uint64_t)p.cand_n[g]);
                v = (uint32_t)cand[p.cand_off[g] + fv];
            } else {
                v = (uint32_t)((ctr >> p.ctr_shift[g]) & 0x7ffull);
            }
            FieldMap fm = p.maps[g];
            or_entropy_word(m, fm.w0, ((v >> fm.shr0) & fm.mask0) << fm.shl0);
            or_entropy_word(m, fm.w1, ((v >> fm.shr1) & fm.mask1) << fm.shl1);
            cs |= v & p.var_cs_mask[g];
        }
        if (checksum_ok(m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], cs, p.cs_bits)) {
            uint32_t pos = atomicAdd(match_count, 1u);
            if (pos < p.max_matches) matches[pos] = ctr;
        }
    }
}

__device__ __forceinline__ uint64_t rotr64(uint64_t x, uint32_t n) { return (x >> n) | (x << (64u - n)); }

__device__ __forceinline__ void sha512_compress(uint64_t h[8], const uint64_t w0[16]) {
    uint64_t w[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) w[i] = w0[i];
    uint64_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    #pragma unroll
    for (uint32_t i = 0; i < 80u; ++i) {
        uint64_t wi;
        if (i < 16u) wi = w[i];
        else {
            uint64_t x = w[(i+1u) & 15u];
            uint64_t y = w[(i+14u) & 15u];
            uint64_t s0 = rotr64(x,1u) ^ rotr64(x,8u) ^ (x >> 7u);
            uint64_t s1 = rotr64(y,19u) ^ rotr64(y,61u) ^ (y >> 6u);
            wi = w[i & 15u] + s0 + w[(i+9u) & 15u] + s1;
            w[i & 15u] = wi;
        }
        uint64_t S1 = rotr64(e,14u) ^ rotr64(e,18u) ^ rotr64(e,41u);
        uint64_t ch = (e & f) ^ (~e & g);
        uint64_t t1 = hh + S1 + ch + K512[i] + wi;
        uint64_t S0 = rotr64(a,28u) ^ rotr64(a,34u) ^ rotr64(a,39u);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

__device__ __forceinline__ void sha512_compress_msg8(uint64_t h[8], const uint64_t m[8], uint64_t lenbits) {
    uint64_t w[16];
    #pragma unroll
    for (int i = 0; i < 8; ++i) w[i] = m[i];
    w[8] = 0x8000000000000000ULL;
    w[9] = 0; w[10] = 0; w[11] = 0; w[12] = 0; w[13] = 0; w[14] = 0;
    w[15] = lenbits;
    sha512_compress(h, w);
}

__device__ __forceinline__ uint64_t load_be64(const uint8_t* p) {
    return ((uint64_t)p[0]<<56)|((uint64_t)p[1]<<48)|((uint64_t)p[2]<<40)|((uint64_t)p[3]<<32)|
           ((uint64_t)p[4]<<24)|((uint64_t)p[5]<<16)|((uint64_t)p[6]<<8)|(uint64_t)p[7];
}

__global__ void bip39_seed_kernel(const uint8_t* pwbuf, SeedParams sp, uint8_t* seedbuf) {
    uint32_t gid = blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= sp.count) return;
    uint32_t idx = sp.base + gid;
    const uint8_t* pw = pwbuf + (uint64_t)idx * sp.stride;
    uint32_t len = (uint32_t)pw[0] | ((uint32_t)pw[1] << 8u);
    const uint8_t* msg = pw + 2;

    uint64_t kw[16] = {0};
    if (len <= 128u) {
        for (uint32_t i = 0; i < len; ++i) kw[i>>3] |= ((uint64_t)msg[i]) << (56u - 8u*(i&7u));
    } else {
        uint64_t hs[8];
        for (int i = 0; i < 8; ++i) hs[i] = IV512[i];
        uint64_t b[16];
        for (int i = 0; i < 16; ++i) b[i] = load_be64(msg + 8*i);
        sha512_compress(hs, b);
        for (int i = 0; i < 16; ++i) b[i] = 0;
        uint32_t rem = len - 128u;
        for (uint32_t i = 0; i < rem; ++i) b[i>>3] |= ((uint64_t)msg[128u+i]) << (56u - 8u*(i&7u));
        b[rem>>3] |= (0x80ULL << (56u - 8u*(rem & 7u)));
        b[15] = (uint64_t)len * 8ULL;
        sha512_compress(hs, b);
        for (int i = 0; i < 8; ++i) kw[i] = hs[i];
    }

    uint64_t kb[16];
    for (int i = 0; i < 16; ++i) kb[i] = kw[i] ^ 0x3636363636363636ULL;
    uint64_t ipad[8]; for (int i = 0; i < 8; ++i) ipad[i] = IV512[i];
    sha512_compress(ipad, kb);
    for (int i = 0; i < 16; ++i) kb[i] = kw[i] ^ 0x5c5c5c5c5c5c5c5cULL;
    uint64_t opad[8]; for (int i = 0; i < 8; ++i) opad[i] = IV512[i];
    sha512_compress(opad, kb);

    uint64_t mb1[16] = {0};
    for (uint32_t i = 0; i < sp.salt_len; ++i)
        mb1[i>>3] |= ((uint64_t)sp.salt[i]) << (56u - 8u*(i&7u));
    uint32_t int_pos = sp.salt_len + 3u;
    mb1[int_pos>>3] |= 0x01ULL << (56u - 8u*(int_pos&7u));
    uint32_t pad_pos = sp.salt_len + 4u;
    mb1[pad_pos>>3] |= 0x80ULL << (56u - 8u*(pad_pos&7u));
    mb1[15] = (uint64_t)(128u + pad_pos) * 8ULL;
    uint64_t ih[8]; for (int i = 0; i < 8; ++i) ih[i] = ipad[i];
    sha512_compress(ih, mb1);
    uint64_t oh[8]; for (int i = 0; i < 8; ++i) oh[i] = opad[i];
    sha512_compress_msg8(oh, ih, 1536ULL);
    uint64_t T[8]; for (int i = 0; i < 8; ++i) T[i] = oh[i];

    for (uint32_t it = 1u; it < 2048u; ++it) {
        for (int i = 0; i < 8; ++i) ih[i] = ipad[i];
        sha512_compress_msg8(ih, oh, 1536ULL);
        for (int i = 0; i < 8; ++i) oh[i] = opad[i];
        sha512_compress_msg8(oh, ih, 1536ULL);
        for (int i = 0; i < 8; ++i) T[i] ^= oh[i];
    }

    uint8_t* out = seedbuf + (uint64_t)idx * 64ULL;
    for (int i = 0; i < 8; ++i) {
        uint64_t v = T[i];
        for (int j = 0; j < 8; ++j) out[i*8+j] = (uint8_t)(v >> (56u - 8u*j));
    }
}

// ============================================================================
// secp256k1 field + EC arithmetic (software, 8x32-bit limbs), port of
// secp256k1.metal. Used for batched k*G public-key derivation on CUDA.
// ============================================================================
__constant__ uint32_t SECP_P[8] = {
    0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
};

__device__ __forceinline__ void fe_copy(uint32_t r[8], const uint32_t a[8]) {
    for (uint32_t i = 0; i < 8; ++i) r[i] = a[i];
}
__device__ __forceinline__ void fe_zero(uint32_t r[8]) {
    for (uint32_t i = 0; i < 8; ++i) r[i] = 0;
}
__device__ __forceinline__ void fe_one(uint32_t r[8]) {
    r[0] = 1; for (uint32_t i = 1; i < 8; ++i) r[i] = 0;
}
__device__ __forceinline__ bool fe_is_zero(const uint32_t a[8]) {
    uint32_t x = 0; for (uint32_t i = 0; i < 8; ++i) x |= a[i]; return x == 0;
}
__device__ __forceinline__ bool fe_eq(const uint32_t a[8], const uint32_t b[8]) {
    uint32_t x = 0; for (uint32_t i = 0; i < 8; ++i) x |= (a[i] ^ b[i]); return x == 0;
}
__device__ __forceinline__ bool fe_ge_p(const uint32_t a[8]) {
    for (int i = 7; i >= 0; --i) {
        if (a[i] > SECP_P[i]) return true;
        if (a[i] < SECP_P[i]) return false;
    }
    return true;
}
__device__ __forceinline__ void fe_sub_p(uint32_t a[8]) {
    uint64_t borrow = 0;
    for (uint32_t i = 0; i < 8; ++i) {
        uint64_t t = (uint64_t)a[i] - (uint64_t)SECP_P[i] - borrow;
        a[i] = (uint32_t)t;
        borrow = (t >> 63) & 1u;
    }
}
__device__ __forceinline__ void fe_add(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t carry = 0;
    for (uint32_t i = 0; i < 8; ++i) {
        uint64_t t = (uint64_t)a[i] + (uint64_t)b[i] + carry;
        r[i] = (uint32_t)t; carry = t >> 32;
    }
    if (carry || fe_ge_p(r)) fe_sub_p(r);
}
__device__ __forceinline__ void fe_sub(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint64_t borrow = 0;
    for (uint32_t i = 0; i < 8; ++i) {
        uint64_t t = (uint64_t)a[i] - (uint64_t)b[i] - borrow;
        r[i] = (uint32_t)t; borrow = (t >> 63) & 1u;
    }
    if (borrow) {
        uint64_t carry = 0;
        for (uint32_t i = 0; i < 8; ++i) {
            uint64_t t = (uint64_t)r[i] + (uint64_t)SECP_P[i] + carry;
            r[i] = (uint32_t)t; carry = t >> 32;
        }
    }
}
__device__ __forceinline__ void fe_reduce(uint32_t prod[16], uint32_t r[8]) {
    uint32_t acc[10];
    for (uint32_t i = 0; i < 8; ++i) acc[i] = prod[i];
    acc[8] = 0; acc[9] = 0;

    uint64_t carry = 0;
    for (uint32_t k = 0; k < 8; ++k) {
        uint64_t t = (uint64_t)acc[k] + (uint64_t)prod[8 + k] * 977u + carry;
        acc[k] = (uint32_t)t; carry = t >> 32;
    }
    acc[8] = (uint32_t)carry;

    carry = 0;
    for (uint32_t k = 0; k < 8; ++k) {
        uint64_t t = (uint64_t)acc[k + 1] + (uint64_t)prod[8 + k] + carry;
        acc[k + 1] = (uint32_t)t; carry = t >> 32;
    }
    acc[9] = (uint32_t)carry;

    uint64_t hi = (uint64_t)acc[8] | ((uint64_t)acc[9] << 32);
    acc[8] = 0; acc[9] = 0;
    uint64_t p0 = 977ull * hi;
    uint64_t t = (uint64_t)acc[0] + (p0 & 0xffffffffull);
    acc[0] = (uint32_t)t; carry = (t >> 32) + (p0 >> 32);
    for (uint32_t k = 1; k < 10; ++k) { t = (uint64_t)acc[k] + carry; acc[k] = (uint32_t)t; carry = t >> 32; }
    t = (uint64_t)acc[1] + (hi & 0xffffffffull);
    acc[1] = (uint32_t)t; carry = (t >> 32) + (hi >> 32);
    for (uint32_t k = 2; k < 10; ++k) { t = (uint64_t)acc[k] + carry; acc[k] = (uint32_t)t; carry = t >> 32; }

    if (acc[8]) {
        uint32_t h = acc[8]; acc[8] = 0;
        t = (uint64_t)acc[0] + (uint64_t)h * 0x3D1u; acc[0] = (uint32_t)t; carry = t >> 32;
        t = (uint64_t)acc[1] + (uint64_t)h + carry;  acc[1] = (uint32_t)t; carry = t >> 32;
        for (uint32_t k = 2; k < 8; ++k) { t = (uint64_t)acc[k] + carry; acc[k] = (uint32_t)t; carry = t >> 32; }
    }

    for (uint32_t i = 0; i < 8; ++i) r[i] = acc[i];
    if (fe_ge_p(r)) fe_sub_p(r);
}
__device__ __forceinline__ void fe_mul(uint32_t r[8], const uint32_t a[8], const uint32_t b[8]) {
    uint32_t prod[16];
    uint64_t lo = 0, hi = 0;
    for (uint32_t col = 0; col < 15; ++col) {
        uint32_t i0 = (col <= 7) ? 0u : (col - 7u);
        uint32_t i1 = (col <= 7) ? col : 7u;
        for (uint32_t i = i0; i <= i1; ++i) {
            uint64_t m = (uint64_t)a[i] * (uint64_t)b[col - i];
            uint64_t t = lo + m; hi += (t < lo) ? 1u : 0u; lo = t;
        }
        prod[col] = (uint32_t)lo;
        lo = (lo >> 32) | (hi << 32); hi >>= 32;
    }
    prod[15] = (uint32_t)lo;
    fe_reduce(prod, r);
}
__device__ __forceinline__ void fe_sqr(uint32_t r[8], const uint32_t a[8]) { fe_mul(r, a, a); }

struct JPoint { uint32_t X[8]; uint32_t Y[8]; uint32_t Z[8]; };

__device__ __forceinline__ bool j_is_inf(const JPoint &P) { return fe_is_zero(P.Z); }

__device__ __forceinline__ void j_double(JPoint &R, const JPoint &P) {
    if (fe_is_zero(P.Y) || fe_is_zero(P.Z)) {
        fe_zero(R.X); fe_zero(R.Y); fe_zero(R.Z); return;
    }
    uint32_t A[8], B[8], C[8], D[8], E[8], F[8], t1[8], t2[8];
    fe_sqr(A, P.X);
    fe_sqr(B, P.Y);
    fe_sqr(C, B);
    fe_add(t1, P.X, B); fe_sqr(t1, t1); fe_sub(t1, t1, A); fe_sub(t1, t1, C);
    fe_add(D, t1, t1);
    fe_add(E, A, A); fe_add(E, E, A);
    fe_sqr(F, E);
    fe_add(t1, D, D); fe_sub(R.X, F, t1);
    fe_sub(t2, D, R.X); fe_mul(t2, E, t2);
    fe_add(t1, C, C); fe_add(t1, t1, t1); fe_add(t1, t1, t1);
    fe_sub(R.Y, t2, t1);
    fe_mul(t1, P.Y, P.Z); fe_add(R.Z, t1, t1);
}

__device__ __forceinline__ void j_add_affine(JPoint &R, const JPoint &P,
                                             const uint32_t qx[8], const uint32_t qy[8]) {
    if (j_is_inf(P)) { fe_copy(R.X, qx); fe_copy(R.Y, qy); fe_one(R.Z); return; }
    uint32_t Z1Z1[8], U2[8], S2[8], H[8], r_[8], HH[8], HHH[8], t1[8], t2[8];
    fe_sqr(Z1Z1, P.Z);
    fe_mul(U2, qx, Z1Z1);
    fe_mul(S2, qy, P.Z); fe_mul(S2, S2, Z1Z1);
    if (fe_eq(U2, P.X)) {
        if (fe_eq(S2, P.Y)) { j_double(R, P); return; }
        fe_zero(R.X); fe_zero(R.Y); fe_zero(R.Z); return;
    }
    fe_sub(H, U2, P.X);
    fe_sub(r_, S2, P.Y);
    fe_sqr(HH, H);
    fe_mul(HHH, H, HH);
    fe_mul(t1, P.X, HH);
    fe_sqr(R.X, r_); fe_sub(R.X, R.X, HHH);
    fe_add(t2, t1, t1); fe_sub(R.X, R.X, t2);
    fe_sub(t2, t1, R.X); fe_mul(t2, r_, t2);
    fe_mul(t1, P.Y, HHH);
    fe_sub(R.Y, t2, t1);
    fe_mul(R.Z, P.Z, H);
}

__device__ __forceinline__ void secp_load_be32(const uint8_t *p, uint32_t out[8]) {
    for (uint32_t i = 0; i < 8; ++i) {
        uint32_t off = (7 - i) * 4;
        out[i] = ((uint32_t)p[off] << 24) | ((uint32_t)p[off + 1] << 16) |
                 ((uint32_t)p[off + 2] << 8) | (uint32_t)p[off + 3];
    }
}
__device__ __forceinline__ void secp_store_be32(uint8_t *p, const uint32_t v[8]) {
    for (uint32_t i = 0; i < 8; ++i) {
        uint32_t off = (7 - i) * 4;
        p[off]     = (uint8_t)(v[i] >> 24);
        p[off + 1] = (uint8_t)(v[i] >> 16);
        p[off + 2] = (uint8_t)(v[i] >> 8);
        p[off + 3] = (uint8_t)(v[i]);
    }
}

__device__ __forceinline__ void secp_scalar_mult_G_comb(const uint32_t k[8],
                                                        const uint8_t *table,
                                                        JPoint &R) {
    fe_zero(R.X); fe_zero(R.Y); fe_zero(R.Z);
    for (uint32_t i = 0; i < 64; ++i) {
        uint32_t d = (k[i >> 3] >> ((i & 7u) * 4u)) & 0xfu;
        if (d == 0) continue;
        const uint8_t *e = table + (uint32_t)((i * 16u + d) * 64u);
        uint32_t tx[8], ty[8];
        secp_load_be32(e, tx);
        secp_load_be32(e + 32, ty);
        JPoint T; j_add_affine(T, R, tx, ty); R = T;
    }
}

__global__ void secp_pub_comb_kernel(const uint8_t *scalars, uint8_t *out,
                                     uint32_t count, const uint8_t *table) {
    uint32_t gid = blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= count) return;
    uint32_t k[8];
    secp_load_be32(scalars + (uint64_t)gid * 32ull, k);
    JPoint R;
    secp_scalar_mult_G_comb(k, table, R);
    uint8_t *dst = out + (uint64_t)gid * 96ull;
    secp_store_be32(dst, R.X);
    secp_store_be32(dst + 32, R.Y);
    secp_store_be32(dst + 64, R.Z);
}

class CudaComputeBackend : public ComputeBackend {
public:
    CudaComputeBackend() : caps_(cuda_caps()) {}
    ~CudaComputeBackend() override { release_all(); }

    const BackendCaps& caps() const override { return caps_; }

    bool init_scan(const std::string& exe,
                   uint32_t grid_threads,
                   uint32_t tg_size,
                   uint64_t match_cap,
                   const std::vector<uint16_t>& cand_words) override {
        (void)exe;
        release_all();
        int count = 0;
        if (cudaGetDeviceCount(&count) != cudaSuccess || count <= 0) {
            std::cerr << "No CUDA device available\n";
            return false;
        }
        cudaDeviceProp prop{};
        if (cudaGetDeviceProperties(&prop, 0) == cudaSuccess) dev_name_ = prop.name;
        cudaSetDevice(0);

        cap_ = std::max<uint64_t>(256, match_cap);
        if (cudaMalloc(&d_count_, sizeof(uint32_t)) != cudaSuccess) return false;
        if (cudaMalloc(&d_matches_, (size_t)cap_ * sizeof(uint64_t)) != cudaSuccess) return false;
        size_t cc = std::max<size_t>(1, cand_words.size());
        if (cudaMalloc(&d_cand_, cc * sizeof(uint16_t)) != cudaSuccess) return false;
        if (!cand_words.empty()) {
            if (cudaMemcpy(d_cand_, cand_words.data(), cand_words.size() * sizeof(uint16_t),
                           cudaMemcpyHostToDevice) != cudaSuccess) return false;
        }
        tg_ = std::min<uint32_t>(tg_size > 0 ? tg_size : 256u, 1024u);
        grid_ = std::max<uint32_t>(grid_threads > 0 ? grid_threads : 262144u, tg_);
        blocks_ = (grid_ + tg_ - 1u) / tg_;
        return true;
    }

    bool scan_batch(const Params& params,
                    std::vector<uint64_t>& out_matches,
                    uint32_t& out_total) override {
        if (!d_count_ || !d_matches_ || !d_cand_) return false;
        Params p = params;
        p.max_matches = (uint32_t)cap_;
        if (cudaMemset(d_count_, 0, sizeof(uint32_t)) != cudaSuccess) return false;
        scan_generic_kernel<<<blocks_, tg_>>>(p, d_count_, d_matches_, d_cand_);
        if (cudaDeviceSynchronize() != cudaSuccess) return false;
        if (cudaMemcpy(&out_total, d_count_, sizeof(uint32_t), cudaMemcpyDeviceToHost) != cudaSuccess) return false;
        uint32_t take = std::min<uint32_t>(out_total, (uint32_t)cap_);
        out_matches.resize(take);
        if (take > 0) {
            if (cudaMemcpy(out_matches.data(), d_matches_, (size_t)take * sizeof(uint64_t),
                           cudaMemcpyDeviceToHost) != cudaSuccess) return false;
        }
        return true;
    }

    bool pbkdf2_batch(const std::vector<std::string>& phrases,
                      size_t off, size_t n,
                      const std::string& passphrase_nfkd,
                      unsigned char* out_seeds) override {
        if (n == 0) return true;
        cudaSetDevice(0);
        if (n > seed_cap_) {
            if (d_pw_) {
                cudaMemset(d_pw_, 0, seed_cap_ * SEED_STRIDE);
                cudaFree(d_pw_); d_pw_ = nullptr;
            }
            if (d_seed_) {
                cudaMemset(d_seed_, 0, seed_cap_ * 64);
                cudaFree(d_seed_); d_seed_ = nullptr;
            }
            seed_cap_ = n;
            if (cudaMalloc(&d_pw_, seed_cap_ * SEED_STRIDE) != cudaSuccess) return false;
            if (cudaMalloc(&d_seed_, seed_cap_ * 64) != cudaSuccess) return false;
        }
        std::vector<uint8_t> pw(n * SEED_STRIDE, 0);
        for (size_t i = 0; i < n; ++i) {
            const std::string& ph = phrases[off + i];
            uint16_t len = (uint16_t)std::min<size_t>(ph.size(), SEED_STRIDE - 2);
            uint8_t* rec = pw.data() + i * SEED_STRIDE;
            rec[0] = (uint8_t)(len & 0xffu);
            rec[1] = (uint8_t)(len >> 8u);
            memcpy(rec + 2, ph.data(), len);
        }
        SeedParams sp;
        memset(&sp, 0, sizeof(sp));
        sp.stride = (uint32_t)SEED_STRIDE;
        sp.base = 0;
        sp.count = (uint32_t)n;
        if (!seed_params_set_salt(sp, passphrase_nfkd)) {
            secure_wipe(pw.data(), pw.size());
            secure_wipe(&sp, sizeof(sp));
            return false;
        }
        if (cudaMemcpy(d_pw_, pw.data(), pw.size(), cudaMemcpyHostToDevice) != cudaSuccess) {
            secure_wipe(pw.data(), pw.size());
            secure_wipe(&sp, sizeof(sp));
            return false;
        }
        secure_wipe(pw.data(), pw.size());
        uint32_t thr = 128u;
        uint32_t blk = ((uint32_t)n + thr - 1u) / thr;
        bip39_seed_kernel<<<blk, thr>>>(d_pw_, sp, d_seed_);
        bool ok = (cudaDeviceSynchronize() == cudaSuccess);
        secure_wipe(&sp, sizeof(sp));
        if (ok) ok = (cudaMemcpy(out_seeds, d_seed_, n * 64, cudaMemcpyDeviceToHost) == cudaSuccess);
        cudaMemset(d_pw_, 0, seed_cap_ * SEED_STRIDE);
        cudaMemset(d_seed_, 0, seed_cap_ * 64);
        return ok;
    }

    bool secp_scalarmult(const unsigned char* privs,
                         size_t n,
                         unsigned char* jac_out) override {
        if (n == 0) return true;
        cudaSetDevice(0);
        if (!d_secp_table_) {
            std::vector<unsigned char> tbl = build_comb_table();
            if (cudaMalloc(&d_secp_table_, tbl.size()) != cudaSuccess) return false;
            if (cudaMemcpy(d_secp_table_, tbl.data(), tbl.size(),
                           cudaMemcpyHostToDevice) != cudaSuccess) return false;
        }
        if (n > secp_cap_) {
            if (d_secp_in_) {
                cudaMemset(d_secp_in_, 0, secp_cap_ * 32);
                cudaFree(d_secp_in_); d_secp_in_ = nullptr;
            }
            if (d_secp_out_) {
                cudaMemset(d_secp_out_, 0, secp_cap_ * 96);
                cudaFree(d_secp_out_); d_secp_out_ = nullptr;
            }
            secp_cap_ = n;
            if (cudaMalloc(&d_secp_in_, secp_cap_ * 32) != cudaSuccess) return false;
            if (cudaMalloc(&d_secp_out_, secp_cap_ * 96) != cudaSuccess) return false;
        }
        if (cudaMemcpy(d_secp_in_, privs, n * 32, cudaMemcpyHostToDevice) != cudaSuccess)
            return false;
        uint32_t thr = 256u;
        uint32_t blk = ((uint32_t)n + thr - 1u) / thr;
        secp_pub_comb_kernel<<<blk, thr>>>(d_secp_in_, d_secp_out_, (uint32_t)n, d_secp_table_);
        bool ok = (cudaDeviceSynchronize() == cudaSuccess);
        if (ok) ok = (cudaMemcpy(jac_out, d_secp_out_, n * 96, cudaMemcpyDeviceToHost) == cudaSuccess);
        cudaMemset(d_secp_in_, 0, secp_cap_ * 32);
        cudaMemset(d_secp_out_, 0, secp_cap_ * 96);
        return ok;
    }

    std::string device_name() const override { return dev_name_.empty() ? "CUDA" : dev_name_; }

private:
    void release_all() {
        if (d_secp_out_) { cudaMemset(d_secp_out_, 0, secp_cap_ * 96); cudaFree(d_secp_out_); d_secp_out_ = nullptr; }
        if (d_secp_in_) { cudaMemset(d_secp_in_, 0, secp_cap_ * 32); cudaFree(d_secp_in_); d_secp_in_ = nullptr; }
        if (d_secp_table_) { cudaFree(d_secp_table_); d_secp_table_ = nullptr; }
        if (d_seed_) { cudaMemset(d_seed_, 0, seed_cap_ * 64); cudaFree(d_seed_); d_seed_ = nullptr; }
        if (d_pw_) { cudaMemset(d_pw_, 0, seed_cap_ * SEED_STRIDE); cudaFree(d_pw_); d_pw_ = nullptr; }
        if (d_cand_) { cudaFree(d_cand_); d_cand_ = nullptr; }
        if (d_matches_) { cudaFree(d_matches_); d_matches_ = nullptr; }
        if (d_count_) { cudaFree(d_count_); d_count_ = nullptr; }
        seed_cap_ = 0;
        secp_cap_ = 0;
    }

    BackendCaps caps_;
    uint32_t* d_count_ = nullptr;
    uint64_t* d_matches_ = nullptr;
    uint16_t* d_cand_ = nullptr;
    uint8_t* d_pw_ = nullptr;
    uint8_t* d_seed_ = nullptr;
    uint8_t* d_secp_table_ = nullptr;
    uint8_t* d_secp_in_ = nullptr;
    uint8_t* d_secp_out_ = nullptr;
    uint64_t cap_ = 0;
    uint32_t grid_ = 0, tg_ = 256, blocks_ = 1;
    size_t seed_cap_ = 0;
    size_t secp_cap_ = 0;
    std::string dev_name_;
};

} // namespace

bool cuda_available() {
    int count = 0;
    return cudaGetDeviceCount(&count) == cudaSuccess && count > 0;
}

BackendCaps cuda_caps() {
    BackendCaps c;
    c.checksum_scan = cuda_available();
    c.pbkdf2 = cuda_available();
    c.secp256k1 = cuda_available();
    c.name = "cuda";
    return c;
}

std::unique_ptr<ComputeBackend> create_cuda_backend() {
    if (!cuda_available()) return nullptr;
    return std::make_unique<CudaComputeBackend>();
}

} // namespace bloodhound
#else
namespace bloodhound {

bool cuda_available() { return false; }

BackendCaps cuda_caps() {
    BackendCaps c;
    c.checksum_scan = false;
    c.pbkdf2 = false;
    c.secp256k1 = false;
    c.name = "cuda";
    return c;
}

std::unique_ptr<ComputeBackend> create_cuda_backend() { return nullptr; }

} // namespace bloodhound
#endif
