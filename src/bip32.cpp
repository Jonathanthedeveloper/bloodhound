#include "bip32.h"
#include "security.h"
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/hmac.h>
#include <openssl/obj_mac.h>
#include <cstdlib>
#include <cstring>
#include <iostream>

namespace {

EC_GROUP *bip32_group() {
    static EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    return group;
}

bool bip32_pubkey_compressed(const unsigned char priv[32], unsigned char out[33]) {
    EC_GROUP *group = bip32_group();
    if (!group) return false;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *k = BN_bin2bn(priv, 32, nullptr);
    EC_POINT *pt = EC_POINT_new(group);
    bool ok = false;
    if (ctx && k && pt && EC_POINT_mul(group, pt, k, nullptr, nullptr, ctx) == 1) {
        size_t n = EC_POINT_point2oct(group, pt, POINT_CONVERSION_COMPRESSED,
                                      out, 33, ctx);
        ok = (n == 33);
    }
    if (pt) EC_POINT_free(pt);
    if (k) BN_clear_free(k);
    if (ctx) BN_CTX_free(ctx);
    return ok;
}

bool bip32_add_il(const unsigned char il_bytes[32], const unsigned char parent_key[32],
                  unsigned char out_key[32], unsigned char out_chain[32],
                  const unsigned char *chain_code) {
    EC_GROUP *group = bip32_group();
    if (!group) return false;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *order = BN_new();
    BIGNUM *il = BN_bin2bn(il_bytes, 32, nullptr);
    BIGNUM *k = BN_bin2bn(parent_key, 32, nullptr);
    bool ok = false;
    if (ctx && order && il && k && EC_GROUP_get_order(group, order, ctx) == 1 &&
        !BN_is_zero(il) && BN_cmp(il, order) < 0) {
        if (BN_mod_add(k, k, il, order, ctx) == 1 && !BN_is_zero(k)) {
            if (BN_bn2binpad(k, out_key, 32) == 32) {
                memcpy(out_chain, chain_code, 32);
                ok = true;
            }
        }
    }
    if (k) BN_clear_free(k);
    if (il) BN_clear_free(il);
    if (order) BN_free(order);
    if (ctx) BN_CTX_free(ctx);
    return ok;
}

} // namespace

bool bip32_master_seed(const unsigned char *seed, size_t seed_len,
                       unsigned char *out_key, unsigned char *out_cc) {
    unsigned char I[64];
    bool ok = HMAC(EVP_sha512(), "Bitcoin seed", 12, seed, seed_len, I, nullptr) != nullptr;
    if (ok) {
        memcpy(out_key, I, 32);
        memcpy(out_cc, I + 32, 32);
    }
    secure_wipe(I, sizeof(I));
    return ok;
}

bool bip32_master(const unsigned char seed[64], unsigned char *out_key,
                  unsigned char *out_cc) {
    return bip32_master_seed(seed, 64, out_key, out_cc);
}

bool bip32_ckd(const unsigned char parent_key[32], const unsigned char parent_cc[32],
               uint32_t index, bool hardened,
               unsigned char *child_key, unsigned char *child_cc) {
    uint32_t idx = hardened ? (index | 0x80000000u) : index;
    unsigned char data[37];
    if (hardened) {
        data[0] = 0;
        memcpy(data + 1, parent_key, 32);
    } else {
        if (!bip32_pubkey_compressed(parent_key, data)) return false;
    }
    data[33] = (unsigned char)(idx >> 24);
    data[34] = (unsigned char)(idx >> 16);
    data[35] = (unsigned char)(idx >> 8);
    data[36] = (unsigned char)idx;

    unsigned char I[64];
    bool ok = HMAC(EVP_sha512(), parent_cc, 32, data, 37, I, nullptr) != nullptr &&
              bip32_add_il(I, parent_key, child_key, child_cc, I + 32);
    secure_wipe(I, sizeof(I));
    secure_wipe(data, sizeof(data));
    return ok;
}

bool bip32_ckd_pub(const unsigned char parent_key[32], const unsigned char parent_cc[32],
                   uint32_t index, const unsigned char parent_cpub[33],
                   unsigned char *child_key, unsigned char *child_cc) {
    unsigned char data[37];
    memcpy(data, parent_cpub, 33);
    data[33] = (unsigned char)(index >> 24);
    data[34] = (unsigned char)(index >> 16);
    data[35] = (unsigned char)(index >> 8);
    data[36] = (unsigned char)index;
    unsigned char I[64];
    bool ok = HMAC(EVP_sha512(), parent_cc, 32, data, 37, I, nullptr) != nullptr &&
              bip32_add_il(I, parent_key, child_key, child_cc, I + 32);
    secure_wipe(I, sizeof(I));
    secure_wipe(data, sizeof(data));
    return ok;
}

bool slip10_ed25519(const unsigned char seed[64],
                    const std::vector<PathStep> &path,
                    unsigned char key_out[32]) {
    unsigned char I[64];
    ScopedSecretBytes I_guard(I, sizeof(I));
    if (!HMAC(EVP_sha512(), "ed25519 seed", 12, seed, 64, I, nullptr)) return false;
    unsigned char key[32], chain[32];
    ScopedSecretBytes key_guard(key, sizeof(key));
    ScopedSecretBytes chain_guard(chain, sizeof(chain));
    memcpy(key, I, 32);
    memcpy(chain, I + 32, 32);
    for (const auto &step : path) {
        if (!step.hardened) { secure_wipe(I, sizeof(I)); return false; }
        uint32_t child = step.index | 0x80000000u;
        unsigned char data[37];
        data[0] = 0;
        memcpy(data + 1, key, 32);
        data[33] = (unsigned char)(child >> 24);
        data[34] = (unsigned char)(child >> 16);
        data[35] = (unsigned char)(child >> 8);
        data[36] = (unsigned char)child;
        bool ok = HMAC(EVP_sha512(), chain, 32, data, 37, I, nullptr) != nullptr;
        secure_wipe(data, sizeof(data));
        if (!ok) { secure_wipe(I, sizeof(I)); return false; }
        memcpy(key, I, 32);
        memcpy(chain, I + 32, 32);
    }
    memcpy(key_out, key, 32);
    secure_wipe(I, sizeof(I));
    return true;
}

std::vector<PathStep> parse_path_steps(const std::string &p) {
    std::vector<PathStep> out;
    size_t i = 0;
    while (i < p.size()) {
        size_t j = p.find('/', i);
        if (j == std::string::npos) j = p.size();
        std::string seg = p.substr(i, j - i);
        i = j + 1;
        if (seg.empty() || seg == "m") continue;
        bool hardened = false;
        if (!seg.empty() && (seg.back() == '\'' || seg.back() == 'h' || seg.back() == 'H')) {
            hardened = true;
            seg.pop_back();
        }
        char *end = nullptr;
        unsigned long v = strtoul(seg.c_str(), &end, 10);
        if (seg.empty() || !end || *end != '\0' || v >= 0x80000000ul) {
            std::cerr << "Bad derivation path segment: " << seg << "\n";
            std::exit(2);
        }
        out.push_back({(uint32_t)v, hardened});
    }
    return out;
}
