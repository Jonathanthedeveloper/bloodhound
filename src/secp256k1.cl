// secp256k1 field + EC arithmetic for OpenCL (software, 8x32-bit limbs).
//
// Exact algorithmic mirror of secp256k1.metal. Used to accelerate BIP32
// secp256k1 public-key derivation on the GPU. Field elements are 8
// little-endian uint limbs (d[0] = least significant). Not constant-time
// (recovery tool, not a wallet).

// p = 2^256 - 2^32 - 977, little-endian limbs.
__constant uint SECP_P[8] = {
    0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu
};

static inline void fe_set(uint r[8], __constant const uint a[8]) {
    for (uint i = 0; i < 8; ++i) r[i] = a[i];
}
static inline void fe_copy(uint r[8], const uint a[8]) {
    for (uint i = 0; i < 8; ++i) r[i] = a[i];
}
static inline void fe_zero(uint r[8]) { for (uint i = 0; i < 8; ++i) r[i] = 0; }
static inline void fe_one(uint r[8]) { r[0] = 1; for (uint i = 1; i < 8; ++i) r[i] = 0; }
static inline bool fe_is_zero(const uint a[8]) {
    uint x = 0; for (uint i = 0; i < 8; ++i) x |= a[i]; return x == 0;
}
static inline bool fe_eq(const uint a[8], const uint b[8]) {
    uint x = 0; for (uint i = 0; i < 8; ++i) x |= (a[i] ^ b[i]); return x == 0;
}
// returns 1 if a >= p
static inline bool fe_ge_p(const uint a[8]) {
    for (int i = 7; i >= 0; --i) {
        if (a[i] > SECP_P[i]) return true;
        if (a[i] < SECP_P[i]) return false;
    }
    return true; // equal
}
static inline void fe_sub_p(uint a[8]) {
    ulong borrow = 0;
    for (uint i = 0; i < 8; ++i) {
        ulong t = (ulong)a[i] - (ulong)SECP_P[i] - borrow;
        a[i] = (uint)t;
        borrow = (t >> 63) & 1u;  // borrow if negative
    }
}
static inline void fe_add(uint r[8], const uint a[8], const uint b[8]) {
    ulong carry = 0;
    for (uint i = 0; i < 8; ++i) {
        ulong t = (ulong)a[i] + (ulong)b[i] + carry;
        r[i] = (uint)t; carry = t >> 32;
    }
    if (carry || fe_ge_p(r)) fe_sub_p(r);
}
static inline void fe_sub(uint r[8], const uint a[8], const uint b[8]) {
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

// Reduce a 16-limb (512-bit) product modulo p, using 2^256 == 2^32 + 977 (mod p).
static inline void fe_reduce(uint prod[16], uint r[8]) {
    uint acc[10];
    for (uint i = 0; i < 8; ++i) acc[i] = prod[i];
    acc[8] = 0; acc[9] = 0;

    // + 977 * H  (H = prod[8..15]) at limb offset 0
    ulong carry = 0;
    for (uint k = 0; k < 8; ++k) {
        ulong t = (ulong)acc[k] + (ulong)prod[8 + k] * 977u + carry;
        acc[k] = (uint)t; carry = t >> 32;
    }
    acc[8] = (uint)carry;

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
    ulong p0 = 977ul * hi;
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

static inline void fe_mul(uint r[8], const uint a[8], const uint b[8]) {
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
static inline void fe_sqr(uint r[8], const uint a[8]) { fe_mul(r, a, a); }

// ---- EC points in Jacobian coordinates (X,Y,Z); infinity iff Z == 0. ----
typedef struct {
    uint X[8];
    uint Y[8];
    uint Z[8];
} JPoint;

static inline bool j_is_inf(const JPoint *P) { return fe_is_zero(P->Z); }

static inline void j_double(JPoint *R, const JPoint *P) {
    if (fe_is_zero(P->Y) || fe_is_zero(P->Z)) {
        fe_zero(R->X); fe_zero(R->Y); fe_zero(R->Z); return;
    }
    uint A[8], B[8], C[8], D[8], E[8], F[8], t1[8], t2[8];
    fe_sqr(A, P->X);                 // A = X^2
    fe_sqr(B, P->Y);                 // B = Y^2
    fe_sqr(C, B);                    // C = B^2
    // D = 2*((X+B)^2 - A - C)
    fe_add(t1, P->X, B); fe_sqr(t1, t1); fe_sub(t1, t1, A); fe_sub(t1, t1, C);
    fe_add(D, t1, t1);
    // E = 3*A
    fe_add(E, A, A); fe_add(E, E, A);
    fe_sqr(F, E);                    // F = E^2
    // X3 = F - 2D
    fe_add(t1, D, D); fe_sub(R->X, F, t1);
    // Y3 = E*(D - X3) - 8*C
    fe_sub(t2, D, R->X); fe_mul(t2, E, t2);
    fe_add(t1, C, C); fe_add(t1, t1, t1); fe_add(t1, t1, t1); // 8C
    fe_sub(R->Y, t2, t1);
    // Z3 = 2*Y*Z
    fe_mul(t1, P->Y, P->Z); fe_add(R->Z, t1, t1);
}

// R = P + Q where Q is affine (qx,qy), P Jacobian. Handles infinities & doubling.
static inline void j_add_affine(JPoint *R, const JPoint *P,
                                const uint qx[8], const uint qy[8]) {
    if (j_is_inf(P)) { fe_copy(R->X, qx); fe_copy(R->Y, qy); fe_one(R->Z); return; }
    uint Z1Z1[8], U2[8], S2[8], H[8], r_[8], HH[8], HHH[8], t1[8], t2[8];
    fe_sqr(Z1Z1, P->Z);
    fe_mul(U2, qx, Z1Z1);                          // U2 = qx*Z1^2
    fe_mul(S2, qy, P->Z); fe_mul(S2, S2, Z1Z1);    // S2 = qy*Z1^3
    if (fe_eq(U2, P->X)) {
        if (fe_eq(S2, P->Y)) { j_double(R, P); return; }
        fe_zero(R->X); fe_zero(R->Y); fe_zero(R->Z); return; // P + (-P) = inf
    }
    fe_sub(H, U2, P->X);
    fe_sub(r_, S2, P->Y);
    fe_sqr(HH, H);
    fe_mul(HHH, H, HH);
    // X3 = r^2 - HHH - 2*X1*HH
    fe_mul(t1, P->X, HH);
    fe_sqr(R->X, r_); fe_sub(R->X, R->X, HHH);
    fe_add(t2, t1, t1); fe_sub(R->X, R->X, t2);
    // Y3 = r*(X1*HH - X3) - Y1*HHH
    fe_sub(t2, t1, R->X); fe_mul(t2, r_, t2);
    fe_mul(t1, P->Y, HHH);
    fe_sub(R->Y, t2, t1);
    // Z3 = Z1*H
    fe_mul(R->Z, P->Z, H);
}

static inline void load_be32(__global const uchar *p, uint out[8]) {
    // 32 big-endian bytes -> little-endian limbs.
    for (uint i = 0; i < 8; ++i) {
        uint off = (7 - i) * 4;
        out[i] = ((uint)p[off] << 24) | ((uint)p[off + 1] << 16) |
                 ((uint)p[off + 2] << 8) | (uint)p[off + 3];
    }
}
static inline void store_be32(__global uchar *p, const uint v[8]) {
    for (uint i = 0; i < 8; ++i) {
        uint off = (7 - i) * 4;
        p[off]     = (uchar)(v[i] >> 24);
        p[off + 1] = (uchar)(v[i] >> 16);
        p[off + 2] = (uchar)(v[i] >> 8);
        p[off + 3] = (uchar)(v[i]);
    }
}

// Windowed fixed-base k*G using the precomputed comb table. The 256-bit scalar
// is split into 64 four-bit windows; window i's digit d selects the affine
// point (d * 2^(4i)) * G from `table` (64*16 entries of X||Y, 32 BE bytes each;
// digit 0 unused). 64 point-additions, no doublings.
static void scalar_mult_G_comb(const uint k[8], __global const uchar *table, JPoint *R) {
    fe_zero(R->X); fe_zero(R->Y); fe_zero(R->Z); // infinity
    for (uint i = 0; i < 64; ++i) {
        uint d = (k[i >> 3] >> ((i & 7u) * 4u)) & 0xfu;
        if (d == 0) continue;
        __global const uchar *e = table + (uint)((i * 16u + d) * 64u);
        uint tx[8], ty[8];
        load_be32(e, tx);
        load_be32(e + 32, ty);
        JPoint T; j_add_affine(&T, R, tx, ty); *R = T;
    }
}

__kernel void secp_pub_comb_kernel(
    __global const uchar *scalars,
    __global uchar *out,
    const uint count,
    __global const uchar *table)
{
    uint gid = (uint)get_global_id(0);
    if (gid >= count) return;
    uint k[8];
    load_be32(scalars + (ulong)gid * 32ul, k);
    JPoint R;
    scalar_mult_G_comb(k, table, &R);
    store_be32(out + (ulong)gid * 96ul, R.X);
    store_be32(out + (ulong)gid * 96ul + 32ul, R.Y);
    store_be32(out + (ulong)gid * 96ul + 64ul, R.Z);
}
