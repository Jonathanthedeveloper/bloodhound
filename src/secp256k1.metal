// secp256k1 field + EC arithmetic for Metal (software, 8x32-bit limbs).
//
// Correctness-first implementation used to accelerate BIP32 secp256k1 public-key
// derivation on the GPU. Validated against OpenSSL via the `secp-selftest`
// subcommand before any search uses it. Field elements are 8 little-endian
// uint32 limbs (d[0] = least significant). Not constant-time (recovery tool,
// not a wallet).
#include <metal_stdlib>
using namespace metal;

// p = 2^256 - 2^32 - 977, little-endian limbs.
constant uint SECP_P[8] = {
    0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
};
// Base point G, affine, little-endian limbs.
constant uint SECP_GX[8] = {
    0x16F81798u, 0x59F2815Bu, 0x2DCE28D9u, 0x029BFCDBu,
    0xCE870B07u, 0x55A06295u, 0xF9DCBBACu, 0x79BE667Eu
};
constant uint SECP_GY[8] = {
    0xFB10D4B8u, 0x9C47D08Fu, 0xA6855419u, 0xFD17B448u,
    0x0E1108A8u, 0x5DA4FBFCu, 0x26A3C465u, 0x483ADA77u
};

static inline void fe_set(thread uint r[8], constant const uint a[8]) {
    for (uint i = 0; i < 8; ++i) r[i] = a[i];
}
static inline void fe_copy(thread uint r[8], const thread uint a[8]) {
    for (uint i = 0; i < 8; ++i) r[i] = a[i];
}
static inline void fe_zero(thread uint r[8]) { for (uint i = 0; i < 8; ++i) r[i] = 0; }
static inline void fe_one(thread uint r[8]) { r[0] = 1; for (uint i = 1; i < 8; ++i) r[i] = 0; }
static inline bool fe_is_zero(const thread uint a[8]) {
    uint x = 0; for (uint i = 0; i < 8; ++i) x |= a[i]; return x == 0;
}
static inline bool fe_eq(const thread uint a[8], const thread uint b[8]) {
    uint x = 0; for (uint i = 0; i < 8; ++i) x |= (a[i] ^ b[i]); return x == 0;
}
// returns 1 if a >= p
static inline bool fe_ge_p(const thread uint a[8]) {
    for (int i = 7; i >= 0; --i) {
        if (a[i] > SECP_P[i]) return true;
        if (a[i] < SECP_P[i]) return false;
    }
    return true; // equal
}
static inline void fe_sub_p(thread uint a[8]) {
    ulong borrow = 0;
    for (uint i = 0; i < 8; ++i) {
        ulong t = (ulong)a[i] - (ulong)SECP_P[i] - borrow;
        a[i] = (uint)t;
        borrow = (t >> 63) & 1u;  // borrow if negative
    }
}
static inline void fe_add(thread uint r[8], const thread uint a[8], const thread uint b[8]) {
    ulong carry = 0;
    for (uint i = 0; i < 8; ++i) {
        ulong t = (ulong)a[i] + (ulong)b[i] + carry;
        r[i] = (uint)t; carry = t >> 32;
    }
    if (carry || fe_ge_p(r)) fe_sub_p(r);
}
static inline void fe_sub(thread uint r[8], const thread uint a[8], const thread uint b[8]) {
    ulong borrow = 0;
    for (uint i = 0; i < 8; ++i) {
        ulong t = (ulong)a[i] - (ulong)b[i] - borrow;
        r[i] = (uint)t; borrow = (t >> 63) & 1u;
    }
    if (borrow) { // add p back
        ulong carry = 0;
        for (uint i = 0; i < 8; ++i) {
            ulong t = (ulong)r[i] + (ulong)SECP_P[i] + carry;
            r[i] = (uint)t; carry = t >> 32;
        }
    }
}

// Reduce a 16-limb (512-bit) product modulo p, using 2^256 ≡ 2^32 + 977 (mod p).
static inline void fe_reduce(thread uint prod[16], thread uint r[8]) {
    uint acc[10];
    for (uint i = 0; i < 8; ++i) acc[i] = prod[i];
    acc[8] = 0; acc[9] = 0;

    // + 977 * H  (H = prod[8..15]) at limb offset 0
    ulong carry = 0;
    for (uint k = 0; k < 8; ++k) {
        ulong t = (ulong)acc[k] + (ulong)prod[8 + k] * 977u + carry;
        acc[k] = (uint)t; carry = t >> 32;
    }
    acc[8] = (uint)carry; // carry < 2^(10)+ fits

    // + (H << 32): prod[8+k] into limb k+1
    carry = 0;
    for (uint k = 0; k < 8; ++k) {
        ulong t = (ulong)acc[k + 1] + (ulong)prod[8 + k] + carry;
        acc[k + 1] = (uint)t; carry = t >> 32;
    }
    acc[9] = (uint)carry;

    // Second fold: value now < 2^289, high part = acc[8..9].
    ulong hi = (ulong)acc[8] | ((ulong)acc[9] << 32);
    acc[8] = 0; acc[9] = 0;
    // + 977*hi at limb 0
    ulong p0 = 977ul * hi;                 // hi < 2^33 -> p0 < 2^43
    ulong t = (ulong)acc[0] + (p0 & 0xfffffffful);
    acc[0] = (uint)t; carry = (t >> 32) + (p0 >> 32);
    for (uint k = 1; k < 10; ++k) { t = (ulong)acc[k] + carry; acc[k] = (uint)t; carry = t >> 32; }
    // + (hi << 32) at limb 1
    t = (ulong)acc[1] + (hi & 0xfffffffful);
    acc[1] = (uint)t; carry = (t >> 32) + (hi >> 32);
    for (uint k = 2; k < 10; ++k) { t = (ulong)acc[k] + carry; acc[k] = (uint)t; carry = t >> 32; }

    // Third fold: value now < 2^257, acc[8] is 0 or 1.
    if (acc[8]) {
        uint h = acc[8]; acc[8] = 0;
        // + R*h, R = 0x1_0000_03D1 -> 0x3D1 at limb0, 1 at limb1
        t = (ulong)acc[0] + (ulong)h * 0x3D1u; acc[0] = (uint)t; carry = t >> 32;
        t = (ulong)acc[1] + (ulong)h + carry;  acc[1] = (uint)t; carry = t >> 32;
        for (uint k = 2; k < 8; ++k) { t = (ulong)acc[k] + carry; acc[k] = (uint)t; carry = t >> 32; }
    }

    for (uint i = 0; i < 8; ++i) r[i] = acc[i];
    if (fe_ge_p(r)) fe_sub_p(r);
}

static inline void fe_mul(thread uint r[8], const thread uint a[8], const thread uint b[8]) {
    uint prod[16];
    ulong lo = 0, hi = 0;
    for (uint col = 0; col < 15; ++col) {
        uint i0 = (col <= 7) ? 0u : (col - 7u);
        uint i1 = (col <= 7) ? col : 7u;
        for (uint i = i0; i <= i1; ++i) {
            ulong m = (ulong)a[i] * (ulong)b[col - i];
            ulong t = lo + m; hi += (t < lo) ? 1u : 0u; lo = t;
        }
        prod[col] = (uint)lo;
        lo = (lo >> 32) | (hi << 32); hi >>= 32;
    }
    prod[15] = (uint)lo;
    fe_reduce(prod, r);
}
static inline void fe_sqr(thread uint r[8], const thread uint a[8]) { fe_mul(r, a, a); }

// Modular inverse via Fermat: a^(p-2) mod p. Exponent = p-2 (little-endian limbs).
static inline void fe_inv(thread uint r[8], const thread uint a[8]) {
    // p - 2 differs from p only in the lowest limb (0xFFFFFC2F -> 0xFFFFFC2D).
    uint e[8];
    e[0] = 0xFFFFFC2Du;
    for (uint i = 1; i < 8; ++i) e[i] = SECP_P[i];
    uint result[8]; fe_one(result);
    uint base[8]; fe_copy(base, a);
    for (uint limb = 0; limb < 8; ++limb) {
        uint w = e[limb];
        for (uint bit = 0; bit < 32; ++bit) {
            if ((w >> bit) & 1u) { uint tmp[8]; fe_mul(tmp, result, base); fe_copy(result, tmp); }
            uint sq[8]; fe_sqr(sq, base); fe_copy(base, sq);
        }
    }
    fe_copy(r, result);
}

// ---- EC points in Jacobian coordinates (X,Y,Z); infinity iff Z == 0. ----
struct JPoint { uint X[8]; uint Y[8]; uint Z[8]; };

static inline bool j_is_inf(const thread JPoint &P) { return fe_is_zero(P.Z); }

static inline void j_double(thread JPoint &R, const thread JPoint &P) {
    if (fe_is_zero(P.Y) || fe_is_zero(P.Z)) { fe_zero(R.X); fe_zero(R.Y); fe_zero(R.Z); return; }
    uint A[8], B[8], C[8], D[8], E[8], F[8], t1[8], t2[8];
    fe_sqr(A, P.X);                 // A = X^2
    fe_sqr(B, P.Y);                 // B = Y^2
    fe_sqr(C, B);                   // C = B^2
    // D = 2*((X+B)^2 - A - C)
    fe_add(t1, P.X, B); fe_sqr(t1, t1); fe_sub(t1, t1, A); fe_sub(t1, t1, C);
    fe_add(D, t1, t1);
    // E = 3*A
    fe_add(E, A, A); fe_add(E, E, A);
    fe_sqr(F, E);                   // F = E^2
    // X3 = F - 2D
    fe_add(t1, D, D); fe_sub(R.X, F, t1);
    // Y3 = E*(D - X3) - 8*C
    fe_sub(t2, D, R.X); fe_mul(t2, E, t2);
    fe_add(t1, C, C); fe_add(t1, t1, t1); fe_add(t1, t1, t1); // 8C
    fe_sub(R.Y, t2, t1);
    // Z3 = 2*Y*Z
    fe_mul(t1, P.Y, P.Z); fe_add(R.Z, t1, t1);
}

// R = P + Q where Q is affine (qx,qy), P Jacobian. Handles infinities & doubling.
static inline void j_add_affine(thread JPoint &R, const thread JPoint &P,
                                const thread uint qx[8], const thread uint qy[8]) {
    if (j_is_inf(P)) { fe_copy(R.X, qx); fe_copy(R.Y, qy); fe_one(R.Z); return; }
    uint Z1Z1[8], U2[8], S2[8], H[8], r_[8], HH[8], HHH[8], t1[8], t2[8];
    fe_sqr(Z1Z1, P.Z);
    fe_mul(U2, qx, Z1Z1);               // U2 = qx*Z1^2
    fe_mul(S2, qy, P.Z); fe_mul(S2, S2, Z1Z1); // S2 = qy*Z1^3
    if (fe_eq(U2, P.X)) {
        if (fe_eq(S2, P.Y)) { j_double(R, P); return; }
        fe_zero(R.X); fe_zero(R.Y); fe_zero(R.Z); return; // P + (-P) = inf
    }
    fe_sub(H, U2, P.X);
    fe_sub(r_, S2, P.Y);
    fe_sqr(HH, H);
    fe_mul(HHH, H, HH);
    // X3 = r^2 - HHH - 2*X1*HH
    fe_mul(t1, P.X, HH);                // t1 = X1*HH
    fe_sqr(R.X, r_); fe_sub(R.X, R.X, HHH);
    fe_add(t2, t1, t1); fe_sub(R.X, R.X, t2);
    // Y3 = r*(X1*HH - X3) - Y1*HHH
    fe_sub(t2, t1, R.X); fe_mul(t2, r_, t2);
    fe_mul(t1, P.Y, HHH);
    fe_sub(R.Y, t2, t1);
    // Z3 = Z1*H
    fe_mul(R.Z, P.Z, H);
}

// Compute k*G in Jacobian coordinates. The expensive scalar multiply runs on
// the GPU; affine conversion (one modular inverse) is left to the CPU, which
// avoids inlining the large fe_inv into this already register-heavy function
// (that triggered miscompilation / spilling on the Metal compiler).
static void scalar_mult_G_jac(const thread uint k[8], thread JPoint &R) {
    fe_zero(R.X); fe_zero(R.Y); fe_zero(R.Z); // infinity
    uint gx[8], gy[8]; fe_set(gx, SECP_GX); fe_set(gy, SECP_GY);
    for (int bit = 255; bit >= 0; --bit) {
        JPoint D; j_double(D, R); R = D;
        uint limb = (uint)(bit >> 5);
        uint b = (k[limb] >> (bit & 31)) & 1u;
        if (b) { JPoint T; j_add_affine(T, R, gx, gy); R = T; }
    }
}

// Windowed fixed-base k*G using a precomputed table of G multiples. The 256-bit
// scalar is split into 64 four-bit windows; window i's digit d selects the
// affine point (d * 2^(4i)) * G from `table` (laid out as 64*16 entries of
// X||Y, 32 big-endian bytes each; digit 0 unused). 64 point-additions, no
// doublings. Returns the Jacobian point; the CPU does the affine conversion.
static inline void load_be32(device const uchar *p, thread uint out[8]);
static void scalar_mult_G_comb(const thread uint k[8], device const uchar *table, thread JPoint &R) {
    fe_zero(R.X); fe_zero(R.Y); fe_zero(R.Z); // infinity
    for (uint i = 0; i < 64; ++i) {
        uint d = (k[i >> 3] >> ((i & 7u) * 4u)) & 0xfu;
        if (d == 0) continue;
        device const uchar *e = table + (uint)((i * 16u + d) * 64u);
        uint tx[8], ty[8];
        load_be32(e, tx);
        load_be32(e + 32, ty);
        JPoint T; j_add_affine(T, R, tx, ty); R = T;
    }
}

static inline void load_be32(device const uchar *p, thread uint out[8]) {
    // 32 big-endian bytes -> little-endian limbs.
    for (uint i = 0; i < 8; ++i) {
        uint off = (7 - i) * 4;
        out[i] = ((uint)p[off] << 24) | ((uint)p[off + 1] << 16) |
                 ((uint)p[off + 2] << 8) | (uint)p[off + 3];
    }
}
static inline void store_be32(device uchar *p, const thread uint v[8]) {
    for (uint i = 0; i < 8; ++i) {
        uint off = (7 - i) * 4;
        p[off]     = (uchar)(v[i] >> 24);
        p[off + 1] = (uchar)(v[i] >> 16);
        p[off + 2] = (uchar)(v[i] >> 8);
        p[off + 3] = (uchar)(v[i]);
    }
}

// Field self-test: out[gid] = (in[gid])^2 mod p, and the next 32 bytes =
// in[gid] * 3 mod p (exercises fe_mul, fe_sqr, fe_add chains).
kernel void fe_test_kernel(device const uchar *in [[buffer(0)]],
                           device uchar *out [[buffer(1)]],
                           constant uint &count [[buffer(2)]],
                           uint gid [[thread_position_in_grid]]) {
    if (gid >= count) return;
    uint a[8]; load_be32(in + gid * 32, a);
    if (fe_ge_p(a)) fe_sub_p(a); // ensure in field
    uint sq[8]; fe_sqr(sq, a);
    store_be32(out + gid * 64, sq);
    // Distinct-operand multiply: a * Gx mod p.
    uint gx[8]; fe_set(gx, SECP_GX);
    uint prod[8]; fe_mul(prod, a, gx);
    store_be32(out + gid * 64 + 32, prod);
}

// Self-test / derivation kernel: scalars[gid] (32 BE bytes) -> out[gid]
// (96 BE bytes = Jacobian X||Y||Z). The CPU converts to affine.
kernel void secp_pub_kernel(device const uchar *scalars [[buffer(0)]],
                            device uchar *out [[buffer(1)]],
                            constant uint &count [[buffer(2)]],
                            uint gid [[thread_position_in_grid]]) {
    if (gid >= count) return;
    uint k[8]; load_be32(scalars + gid * 32, k);
    JPoint R; scalar_mult_G_jac(k, R);
    store_be32(out + gid * 96, R.X);
    store_be32(out + gid * 96 + 32, R.Y);
    store_be32(out + gid * 96 + 64, R.Z);
}

// Windowed (comb) variant: same output, using the precomputed G-multiples table.
kernel void secp_pub_comb_kernel(device const uchar *scalars [[buffer(0)]],
                                 device uchar *out [[buffer(1)]],
                                 constant uint &count [[buffer(2)]],
                                 device const uchar *table [[buffer(3)]],
                                 uint gid [[thread_position_in_grid]]) {
    if (gid >= count) return;
    uint k[8]; load_be32(scalars + gid * 32, k);
    JPoint R; scalar_mult_G_comb(k, table, R);
    store_be32(out + gid * 96, R.X);
    store_be32(out + gid * 96 + 32, R.Y);
    store_be32(out + gid * 96 + 64, R.Z);
}
