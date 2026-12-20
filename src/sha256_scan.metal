#include <metal_stdlib>
#include <metal_atomic>
using namespace metal;

struct FieldMap {
    uint w0, shr0, mask0, shl0;
    uint w1, shr1, mask1, shl1;
};

struct Params {
    uint base[8];          // fixed entropy bits (32-bit big-endian words)
    uint checksum;         // fixed checksum bits from a fixed last word
    uint ctr_shift[5];     // 11-bit counter field shift for each unknown word
    uint max_matches;
    ulong start;
    ulong count;
    uint nvar;             // number of unknown words (0..5)
    uint cs_bits;          // 4 for 12-word BIP-39, 8 for 24-word BIP-39
    uint var_cs_mask[5];   // checksum bits contributed by an unknown last word
    FieldMap maps[5];      // entropy-bit mapping for each unknown word
    // --- per-blank mask support (appended; keep 8-byte members last) ---
    uint use_cand;         // 1: decode blanks via mixed-radix candidate table
    uint cand_n[5];        // radix (candidate count) of each blank
    uint cand_off[5];      // offset of each blank's list in the candidate buffer
    ulong cand_stride[5];  // product of earlier radices (field 0 fastest)
};

constant uint K[64] = {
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

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) ((z) ^ ((x) & ((y) ^ (z))))
#define MAJ(x, y, z) (((x) & (y)) | ((z) & ((x) | (y))))
#define BSIG0(x) (ROTR((x), 2) ^ ROTR((x), 13) ^ ROTR((x), 22))
#define BSIG1(x) (ROTR((x), 6) ^ ROTR((x), 11) ^ ROTR((x), 25))
#define SSIG0(x) (ROTR((x), 7) ^ ROTR((x), 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR((x), 17) ^ ROTR((x), 19) ^ ((x) >> 10))

// BIP-39 checksum test. cs_bits is 4 for 12 words (128-bit entropy) and
// 8 for 24 words (256-bit entropy). For 12-word phrases m4..m7 are ignored.
static inline bool checksum_ok(
    uint m0, uint m1, uint m2, uint m3,
    uint m4, uint m5, uint m6, uint m7,
    uint expected, uint cs_bits)
{
    bool is12 = (cs_bits == 4u);
    uint w[16];
    w[0] = m0;
    w[1] = m1;
    w[2] = m2;
    w[3] = m3;
    if (is12) {
        w[4] = 0x80000000u; // SHA-256 padding after 16-byte entropy
        w[5] = 0u;
        w[6] = 0u;
        w[7] = 0u;
        w[8] = 0u;
    } else {
        w[4] = m4;
        w[5] = m5;
        w[6] = m6;
        w[7] = m7;
        w[8] = 0x80000000u; // SHA-256 padding after 32-byte entropy
    }
    w[9]  = 0u;
    w[10] = 0u;
    w[11] = 0u;
    w[12] = 0u;
    w[13] = 0u;
    w[14] = 0u;
    w[15] = is12 ? 0x00000080u : 0x00000100u; // 128 or 256 bits

    uint a = 0x6a09e667u;
    uint b = 0xbb67ae85u;
    uint c = 0x3c6ef372u;
    uint d = 0xa54ff53au;
    uint e = 0x510e527fu;
    uint f = 0x9b05688cu;
    uint g = 0x1f83d9abu;
    uint h = 0x5be0cd19u;

    #pragma unroll
    for (uint i = 0; i < 64; ++i) {
        uint wi;
        if (i < 16) {
            wi = w[i];
        } else {
            uint x = w[(i + 1u) & 15u];
            uint y = w[(i + 14u) & 15u];
            wi = w[i & 15u] + SSIG0(x) + w[(i + 9u) & 15u] + SSIG1(y);
            w[i & 15u] = wi;
        }
        uint t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + wi;
        uint t2 = BSIG0(a) + MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    uint h0 = a + 0x6a09e667u;
    uint digest_cs = is12 ? ((h0 >> 24) >> 4) : (h0 >> 24);
    return digest_cs == expected;
}

static inline void or_entropy_word(uint m[8], uint idx, uint val)
{
    switch (idx) {
        case 0: m[0] |= val; break;
        case 1: m[1] |= val; break;
        case 2: m[2] |= val; break;
        case 3: m[3] |= val; break;
        case 4: m[4] |= val; break;
        case 5: m[5] |= val; break;
        case 6: m[6] |= val; break;
        case 7: m[7] |= val; break;
        default: break;
    }
}

// General-purpose kernel: 12 or 24 words, any blank positions, up to 5
// unknown words. Each blank's 11 bits come from its own counter field.
kernel void scan_generic_kernel(
    device const Params &p [[buffer(0)]],
    device atomic_uint *match_count [[buffer(1)]],
    device ulong *matches [[buffer(2)]],
    device const ushort *cand [[buffer(3)]],
    uint gid [[thread_position_in_grid]],
    uint grid_size [[threads_per_grid]])
{
    const ulong start = p.start;
    const ulong end = start + p.count;
    const uint max_matches = p.max_matches;
    const uint nvar = p.nvar;
    const uint cs_bits = p.cs_bits;
    const uint use_cand = p.use_cand;

    for (ulong ctr = start + (ulong)gid; ctr < end; ctr += (ulong)grid_size) {
        uint m[8] = {
            p.base[0], p.base[1], p.base[2], p.base[3],
            p.base[4], p.base[5], p.base[6], p.base[7]
        };
        uint cs = p.checksum;

        for (uint g = 0; g < 5; ++g) {
            if (g >= nvar) break;
            uint v;
            if (use_cand) {
                uint fv = (uint)((ctr / p.cand_stride[g]) % (ulong)p.cand_n[g]);
                v = (uint)cand[p.cand_off[g] + fv]; // actual 11-bit word index
            } else {
                v = (uint)((ctr >> p.ctr_shift[g]) & 0x7ffull);
            }
            FieldMap fm = p.maps[g];
            uint c0 = ((v >> fm.shr0) & fm.mask0) << fm.shl0;
            or_entropy_word(m, fm.w0, c0);
            uint c1 = ((v >> fm.shr1) & fm.mask1) << fm.shl1;
            or_entropy_word(m, fm.w1, c1);
            cs |= v & p.var_cs_mask[g];
        }

        if (checksum_ok(m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7],
                        cs, cs_bits)) {
            uint pos = atomic_fetch_add_explicit(match_count, 1u, memory_order_relaxed);
            if (pos < max_matches) matches[pos] = ctr;
        }
    }
}

// ============================================================================
// BIP-39 seed derivation: PBKDF2-HMAC-SHA512 (2048 iterations, salt "mnemonic")
// on the GPU. Each thread derives one 64-byte seed from one mnemonic password.
// ============================================================================

struct SeedParams {
    uint stride;   // bytes per password record in pwbuf (2-byte length + bytes)
    uint base;     // global candidate index of first thread
    uint count;    // candidates in this dispatch
    uint salt_len; // bytes in salt ("mnemonic" + NFKD passphrase), max 115
    uchar salt[116];
};

constant ulong K512[80] = {
    0x428a2f98d728ae22UL,0x7137449123ef65cdUL,0xb5c0fbcfec4d3b2fUL,0xe9b5dba58189dbbcUL,
    0x3956c25bf348b538UL,0x59f111f1b605d019UL,0x923f82a4af194f9bUL,0xab1c5ed5da6d8118UL,
    0xd807aa98a3030242UL,0x12835b0145706fbeUL,0x243185be4ee4b28cUL,0x550c7dc3d5ffb4e2UL,
    0x72be5d74f27b896fUL,0x80deb1fe3b1696b1UL,0x9bdc06a725c71235UL,0xc19bf174cf692694UL,
    0xe49b69c19ef14ad2UL,0xefbe4786384f25e3UL,0x0fc19dc68b8cd5b5UL,0x240ca1cc77ac9c65UL,
    0x2de92c6f592b0275UL,0x4a7484aa6ea6e483UL,0x5cb0a9dcbd41fbd4UL,0x76f988da831153b5UL,
    0x983e5152ee66dfabUL,0xa831c66d2db43210UL,0xb00327c898fb213fUL,0xbf597fc7beef0ee4UL,
    0xc6e00bf33da88fc2UL,0xd5a79147930aa725UL,0x06ca6351e003826fUL,0x142929670a0e6e70UL,
    0x27b70a8546d22ffcUL,0x2e1b21385c26c926UL,0x4d2c6dfc5ac42aedUL,0x53380d139d95b3dfUL,
    0x650a73548baf63deUL,0x766a0abb3c77b2a8UL,0x81c2c92e47edaee6UL,0x92722c851482353bUL,
    0xa2bfe8a14cf10364UL,0xa81a664bbc423001UL,0xc24b8b70d0f89791UL,0xc76c51a30654be30UL,
    0xd192e819d6ef5218UL,0xd69906245565a910UL,0xf40e35855771202aUL,0x106aa07032bbd1b8UL,
    0x19a4c116b8d2d0c8UL,0x1e376c085141ab53UL,0x2748774cdf8eeb99UL,0x34b0bcb5e19b48a8UL,
    0x391c0cb3c5c95a63UL,0x4ed8aa4ae3418acbUL,0x5b9cca4f7763e373UL,0x682e6ff3d6b2b8a3UL,
    0x748f82ee5defb2fcUL,0x78a5636f43172f60UL,0x84c87814a1f0ab72UL,0x8cc702081a6439ecUL,
    0x90befffa23631e28UL,0xa4506cebde82bde9UL,0xbef9a3f7b2c67915UL,0xc67178f2e372532bUL,
    0xca273eceea26619cUL,0xd186b8c721c0c207UL,0xeada7dd6cde0eb1eUL,0xf57d4f7fee6ed178UL,
    0x06f067aa72176fbaUL,0x0a637dc5a2c898a6UL,0x113f9804bef90daeUL,0x1b710b35131c471bUL,
    0x28db77f523047d84UL,0x32caab7b40c72493UL,0x3c9ebe0a15c9bebcUL,0x431d67c49c100d4cUL,
    0x4cc5d4becb3e42b6UL,0x597f299cfc657e2aUL,0x5fcb6fab3ad6faecUL,0x6c44198c4a475817UL
};

constant ulong IV512[8] = {
    0x6a09e667f3bcc908UL,0xbb67ae8584caa73bUL,0x3c6ef372fe94f82bUL,0xa54ff53a5f1d36f1UL,
    0x510e527fade682d1UL,0x9b05688c2b3e6c1fUL,0x1f83d9abfb41bd6bUL,0x5be0cd19137e2179UL
};

static inline ulong pb_rotr(ulong x, uint n) { return (x >> n) | (x << (64 - n)); }

static inline void sha512_compress(thread ulong *h, const ulong w0[16]) {
    ulong w[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) w[i] = w0[i];
    ulong a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    #pragma unroll
    for (uint i = 0; i < 80; ++i) {
        ulong wi;
        if (i < 16) {
            wi = w[i];
        } else {
            ulong x = w[(i+1u) & 15u];
            ulong y = w[(i+14u) & 15u];
            ulong s0 = pb_rotr(x,1) ^ pb_rotr(x,8) ^ (x >> 7);
            ulong s1 = pb_rotr(y,19) ^ pb_rotr(y,61) ^ (y >> 6);
            wi = w[i & 15u] + s0 + w[(i+9u) & 15u] + s1;
            w[i & 15u] = wi;
        }
        ulong S1 = pb_rotr(e,14) ^ pb_rotr(e,18) ^ pb_rotr(e,41);
        ulong ch = (e & f) ^ (~e & g);
        ulong t1 = hh + S1 + ch + K512[i] + wi;
        ulong S0 = pb_rotr(a,28) ^ pb_rotr(a,34) ^ pb_rotr(a,39);
        ulong maj = (a & b) ^ (a & c) ^ (b & c);
        ulong t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

// Compress a 64-byte message (8 words) padded to one 128-byte block; lenbits
// is the total message length in bits including any pre-hashed prefix block.
static inline void sha512_compress_msg8(thread ulong *h, const ulong m[8], ulong lenbits) {
    ulong w[16];
    #pragma unroll
    for (int i=0;i<8;i++) w[i]=m[i];
    w[8]=0x8000000000000000UL;
    w[9]=0; w[10]=0; w[11]=0; w[12]=0; w[13]=0; w[14]=0;
    w[15]=lenbits;
    ulong a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    #pragma unroll
    for (uint i = 0; i < 80; ++i) {
        ulong wi;
        if (i < 16) { wi = w[i]; }
        else {
            ulong x = w[(i+1u) & 15u];
            ulong y = w[(i+14u) & 15u];
            ulong s0 = pb_rotr(x,1) ^ pb_rotr(x,8) ^ (x >> 7);
            ulong s1 = pb_rotr(y,19) ^ pb_rotr(y,61) ^ (y >> 6);
            wi = w[i & 15u] + s0 + w[(i+9u) & 15u] + s1;
            w[i & 15u] = wi;
        }
        ulong S1 = pb_rotr(e,14) ^ pb_rotr(e,18) ^ pb_rotr(e,41);
        ulong ch = (e & f) ^ (~e & g);
        ulong t1 = hh + S1 + ch + K512[i] + wi;
        ulong S0 = pb_rotr(a,28) ^ pb_rotr(a,34) ^ pb_rotr(a,39);
        ulong maj = (a & b) ^ (a & c) ^ (b & c);
        ulong t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static inline ulong load_be64(device const uchar *p) {
    return ((ulong)p[0]<<56)|((ulong)p[1]<<48)|((ulong)p[2]<<40)|((ulong)p[3]<<32)|
           ((ulong)p[4]<<24)|((ulong)p[5]<<16)|((ulong)p[6]<<8)|(ulong)p[7];
}

// Supports passwords up to 239 bytes. Every valid 12/24-word BIP-39 phrase is
// shorter (maximum 215 bytes for 24 words), so all generated candidates fit.
kernel void bip39_seed_kernel(device const uchar *pwbuf [[buffer(0)]],
                              constant SeedParams &sp [[buffer(1)]],
                              device uchar *seedbuf [[buffer(2)]],
                              uint gid [[thread_position_in_grid]]) {
    if (gid >= sp.count) return;
    uint idx = sp.base + gid;
    device const uchar *pw = pwbuf + (ulong)idx * sp.stride;
    uint len = (uint)pw[0] | ((uint)pw[1] << 8);
    device const uchar *msg = pw + 2;

    ulong kw[16];
    for (int i=0;i<16;i++) kw[i]=0;
    if (len <= 128) {
        for (uint i=0;i<len;i++) kw[i>>3] |= ((ulong)msg[i]) << (56 - 8*(i&7));
    } else {
        ulong hs[8];
        for (int i=0;i<8;i++) hs[i]=IV512[i];
        ulong b[16];
        for (int i=0;i<16;i++) b[i]=load_be64(msg + 8*i);
        sha512_compress(hs, b);
        for (int i=0;i<16;i++) b[i]=0;
        uint rem = len - 128;
        for (uint i=0;i<rem;i++) b[i>>3] |= ((ulong)msg[128+i]) << (56 - 8*(i&7));
        b[rem>>3] |= (0x80UL << (56 - 8*(rem & 7)));
        b[15] = (ulong)len * 8;
        sha512_compress(hs, b);
        for (int i=0;i<8;i++) kw[i]=hs[i];
    }

    ulong kb[16];
    for (int i=0;i<16;i++) kb[i] = kw[i] ^ 0x3636363636363636UL;
    ulong ipad[8]; for (int i=0;i<8;i++) ipad[i]=IV512[i];
    sha512_compress(ipad, kb);
    for (int i=0;i<16;i++) kb[i] = kw[i] ^ 0x5c5c5c5c5c5c5c5cUL;
    ulong opad[8]; for (int i=0;i<8;i++) opad[i]=IV512[i];
    sha512_compress(opad, kb);

    // U1 = HMAC(password, salt || 00000001), salt = "mnemonic" + passphrase
    ulong mb1[16];
    for (int i=0;i<16;i++) mb1[i]=0;
    for (uint i=0;i<sp.salt_len;i++) mb1[i>>3] |= ((ulong)sp.salt[i]) << (56 - 8*(i&7));
    uint int_pos = sp.salt_len + 3;  // last byte of big-endian 32-bit INT(1)
    mb1[int_pos>>3] |= 0x01UL << (56 - 8*(int_pos&7));
    uint pad_pos = sp.salt_len + 4;
    mb1[pad_pos>>3] |= 0x80UL << (56 - 8*(pad_pos&7));
    mb1[15] = (ulong)(128 + pad_pos) * 8UL;
    ulong ih[8]; for (int i=0;i<8;i++) ih[i]=ipad[i];
    sha512_compress(ih, mb1);
    ulong oh[8]; for (int i=0;i<8;i++) oh[i]=opad[i];
    sha512_compress_msg8(oh, ih, 1536UL);
    ulong T[8]; for (int i=0;i<8;i++) T[i]=oh[i];

    for (uint it=1; it<2048; ++it) {
        for (int i=0;i<8;i++) ih[i]=ipad[i];
        sha512_compress_msg8(ih, oh, 1536UL);
        for (int i=0;i<8;i++) oh[i]=opad[i];
        sha512_compress_msg8(oh, ih, 1536UL);
        for (int i=0;i<8;i++) T[i]^=oh[i];
    }

    device uchar *out = seedbuf + (ulong)idx * 64;
    for (int i=0;i<8;i++) {
        ulong v=T[i];
        for (int j=0;j<8;j++) out[i*8+j]=(uchar)(v >> (56 - 8*j));
    }
}
