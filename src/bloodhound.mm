// Fast BIP-39 checksum scanner (Apple Metal GPU) + multi-chain address matcher.
//
// Build: ./build.sh
// Derive: ./bloodhound derive --phrase "12 or 24 words" [--chain solana|ethereum|bitcoin]
// Generate: ./bloodhound generate --words 12|24 --count 10
// Scan:  ./bloodhound scan --template "<12 or 24 words, ? for blanks>" --limit 10
// Match: ./bloodhound target --target <ADDRESS> --template "<12 or 24 words, ? for blanks>"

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

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>
#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#if defined(__APPLE__)
#include <pthread.h>
#include <sys/qos.h>
#endif
#if !defined(_WIN32)
#include <sys/stat.h>
#include <sys/types.h>
#endif
#include <iomanip>
#include <iostream>
#include <mutex>
#include <random>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>
#include "util.h"
#include "backend.h"
#include "metal_backend.h"
#include "secp_gpu.h"
#include "nfkd.h"
#include "security.h"
#include "bip39.h"
#include "bip32.h"
#include "term_input.h"
#include "checkpoint.h"



#if BLOODHOUND_HAS_METAL
struct SeedSlot {
    id<MTLBuffer> pwbuf;
    id<MTLBuffer> seedbuf;
    id<MTLBuffer> spbuf;
    id<MTLCommandBuffer> cb;
    std::vector<uint64_t> ctrs;
    bool busy = false;
};
#endif

static std::vector<std::string> g_words;
static std::unordered_map<std::string, int> g_index;

#include "encoding.h"

static bool load_wordlist(const char *argv0, const std::string &path) {
    std::string p = path;
    if (p.empty()) {
        std::string exe = argv0 ? argv0 : ".";
        size_t slash = exe.find_last_of('/');
        std::string dir = (slash == std::string::npos) ? "." : exe.substr(0, slash);
        p = dir + "/wordlists/english.txt";
    } else if (p.find('/') == std::string::npos) {
        // Bare name (e.g. "spanish"): look next to the executable, then in
        // the bundled wordlists/ folder next to the executable.
        std::string exe = argv0 ? argv0 : ".";
        size_t slash = exe.find_last_of('/');
        std::string dir = (slash == std::string::npos) ? "." : exe.substr(0, slash);
        std::string cand = dir + "/" + p;
        std::ifstream f(cand);
        if (f) {
            p = cand;
        } else {
            std::string cand2 = dir + "/" + p + ".txt";
            std::ifstream f2(cand2);
            if (f2) p = cand2;
        }
        if (p.find('/') == std::string::npos) {
            std::string cand3 = dir + "/wordlists/" + p;
            std::ifstream f3(cand3);
            if (f3) { p = cand3; }
            else {
                std::string cand4 = dir + "/wordlists/" + p + ".txt";
                std::ifstream f4(cand4);
                if (f4) p = cand4;
            }
        }
    }
    std::ifstream f(p);
    if (!f) {
        std::cerr << "Cannot open wordlist: " << p << "\n";
        return false;
    }
    std::string w;
    while (f >> w) {
        // BIP-39 canonical form is Unicode NFKD. Official wordlists are
        // distributed in NFD, and users may type NFC or compatibility forms.
        std::string n = to_nfkd(w);
        if (g_index.find(n) == g_index.end()) {
            g_index[n] = (int)g_words.size();
            g_words.push_back(n);
        }
        g_index[w] = g_index[n];
    }
    if (g_words.size() != 2048) {
        std::cerr << "Wordlist has " << g_words.size() << " words, expected 2048\n";
        return false;
    }
    return true;
}

#include "core_types.h"

// Normalize a BIP-39 mnemonic to NFKD and map each word through the loaded
// wordlist. On failure `bad` is set to the first unknown word.
static bool phrase_to_indices(const std::string &phrase, std::vector<int> &idx,
                              std::string &bad) {
    idx.clear();
    std::string norm = to_nfkd(phrase);
    std::istringstream iss(norm);
    std::string w;
    bool ok = true;
    while (iss >> w) {
        auto it = g_index.find(w);
        if (it == g_index.end()) {
            bad = w;
            ok = false;
            break;
        }
        idx.push_back(it->second);
    }
    secure_wipe_string(w);
    secure_wipe_string(norm);
    return ok;
}

static bool path_all_hardened(const std::vector<PathStep> &path) {
    for (const auto &s : path) if (!s.hardened) return false;
    return true;
}

static bool keccak256(const unsigned char *data, size_t len, unsigned char out[32]) {
    static EVP_MD *md = EVP_MD_fetch(nullptr, "KECCAK-256", nullptr);
    if (!md) return false;
    unsigned int outlen = 0;
    return EVP_Digest(data, len, out, &outlen, md, nullptr) == 1 && outlen == 32;
}

static bool ripemd160(const unsigned char *data, size_t len, unsigned char out[20]) {
    static EVP_MD *md = EVP_MD_fetch(nullptr, "RIPEMD160", nullptr);
    if (!md) return false;
    unsigned int outlen = 0;
    return EVP_Digest(data, len, out, &outlen, md, nullptr) == 1 && outlen == 20;
}

static bool hash160(const unsigned char *data, size_t len, unsigned char out[20]) {
    unsigned char sha[SHA256_DIGEST_LENGTH];
    SHA256(data, len, sha);
    return ripemd160(sha, SHA256_DIGEST_LENGTH, out);
}

static bool sha3_256(const unsigned char *data, size_t len, unsigned char out[32]) {
    static EVP_MD *md = EVP_MD_fetch(nullptr, "SHA3-256", nullptr);
    if (!md) return false;
    unsigned int outlen = 0;
    return EVP_Digest(data, len, out, &outlen, md, nullptr) == 1 && outlen == 32;
}

static bool blake2b_256(const unsigned char *data, size_t len, unsigned char out[32]) {
    return crypto_generichash(out, 32, data, len, nullptr, 0) == 0;
}

static bool derive_solana_seed(const unsigned char seed[64],
                               const std::vector<PathStep> &path,
                               unsigned char priv[32], unsigned char pub[32]) {
    unsigned char key[32];
    if (!slip10_ed25519(seed, path, key)) return false;
    unsigned char sk[64];
    if (crypto_sign_seed_keypair(pub, sk, key) != 0) {
        secure_wipe(key, sizeof(key));
        return false;
    }
    memcpy(priv, key, 32);
    secure_wipe(sk, sizeof(sk));
    secure_wipe(key, sizeof(key));
    return true;
}

static EC_GROUP *secp_group() {
    static EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    return group;
}

bool secp_pubkey(const unsigned char priv[32], unsigned char *out,
                        size_t out_cap, size_t &out_len, bool compressed) {
    EC_GROUP *group = secp_group();
    if (!group) return false;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *k = BN_bin2bn(priv, 32, nullptr);
    EC_POINT *pt = EC_POINT_new(group);
    bool ok = false;
    if (ctx && k && pt && EC_POINT_mul(group, pt, k, nullptr, nullptr, ctx) == 1) {
        size_t n = EC_POINT_point2oct(group, pt,
                                      compressed ? POINT_CONVERSION_COMPRESSED
                                                 : POINT_CONVERSION_UNCOMPRESSED,
                                      out, out_cap, ctx);
        if (n > 0) {
            out_len = n;
            ok = true;
        }
    }
    if (pt) EC_POINT_free(pt);
    if (k) BN_free(k);
    if (ctx) BN_CTX_free(ctx);
    return ok;
}

static bool bip32_derive(const unsigned char seed[64], const std::vector<PathStep> &path,
                         unsigned char out_key[32]) {
    unsigned char key[32], chain[32];
    if (!bip32_master(seed, key, chain)) return false;
    for (const auto &step : path) {
        unsigned char next_key[32], next_chain[32];
        if (!bip32_ckd(key, chain, step.index, step.hardened, next_key, next_chain)) return false;
        memcpy(key, next_key, 32);
        memcpy(chain, next_chain, 32);
    }
    memcpy(out_key, key, 32);
    return true;
}

// Derive a BIP32 node, returning both its private key and chain code.
static bool bip32_derive_node(const unsigned char seed[64], const std::vector<PathStep> &path,
                              unsigned char out_key[32], unsigned char out_chain[32]) {
    unsigned char key[32], chain[32];
    if (!bip32_master(seed, key, chain)) return false;
    for (const auto &step : path) {
        unsigned char next_key[32], next_chain[32];
        if (!bip32_ckd(key, chain, step.index, step.hardened, next_key, next_chain)) return false;
        memcpy(key, next_key, 32);
        memcpy(chain, next_chain, 32);
    }
    memcpy(out_key, key, 32);
    memcpy(out_chain, chain, 32);
    return true;
}

static bool hash160(const unsigned char *data, size_t len, unsigned char out[20]);

// Serialize the account node at `path` as an extended public key (xpub).
// Metadata (version/depth/fingerprint/child number) is filled in correctly, but
// note that xpub matching compares only the chain code + public key.
static bool serialize_xpub(const unsigned char seed[64], const std::vector<PathStep> &path,
                           std::string &out) {
    unsigned char key[32], chain[32];
    if (!bip32_derive_node(seed, path, key, chain)) return false;
    unsigned char cpub[33]; size_t plen = 0;
    if (!secp_pubkey(key, cpub, sizeof(cpub), plen, true) || plen != 33) return false;
    unsigned char fp[4] = {0, 0, 0, 0};
    if (!path.empty()) {
        std::vector<PathStep> parent(path.begin(), path.end() - 1);
        unsigned char pk[32], pc[32];
        if (!bip32_derive_node(seed, parent, pk, pc)) return false;
        unsigned char ppub[33]; size_t pl = 0;
        if (!secp_pubkey(pk, ppub, sizeof(ppub), pl, true) || pl != 33) return false;
        unsigned char h160[20];
        if (!hash160(ppub, 33, h160)) return false;
        memcpy(fp, h160, 4);
    }
    uint32_t childnum = path.empty() ? 0u
        : (path.back().index | (path.back().hardened ? 0x80000000u : 0u));
    unsigned char payload[78];
    uint32_t ver = 0x0488B21Eu; // "xpub"
    payload[0] = (unsigned char)(ver >> 24); payload[1] = (unsigned char)(ver >> 16);
    payload[2] = (unsigned char)(ver >> 8);  payload[3] = (unsigned char)ver;
    payload[4] = (unsigned char)path.size();
    memcpy(payload + 5, fp, 4);
    payload[9]  = (unsigned char)(childnum >> 24); payload[10] = (unsigned char)(childnum >> 16);
    payload[11] = (unsigned char)(childnum >> 8);  payload[12] = (unsigned char)childnum;
    memcpy(payload + 13, chain, 32);
    memcpy(payload + 45, cpub, 33);
    out = base58check_encode(payload, 78);
    return true;
}

// Decode an extended public key to its canonical match string: compressed
// public key (33 bytes) + chain code (32 bytes), hex, colon-separated. Matching
// compares only these, so version/depth/fingerprint metadata is ignored.
static bool xpub_canonical(const std::string &ext, std::string &canonical) {
    std::vector<unsigned char> payload;
    if (!base58check_decode(ext, payload) || payload.size() != 78) return false;
    const unsigned char *chain = payload.data() + 13;
    const unsigned char *key = payload.data() + 45;
    if (key[0] != 0x02 && key[0] != 0x03) return false; // must be a public key
    canonical = hex32(key, 33) + ":" + hex32(chain, 32);
    return true;
}

// Convert a GPU Jacobian point (X,Y,Z, 32 big-endian bytes each) to affine
// (X,Y). Returns false for the point at infinity (Z == 0).
bool jac_to_affine(const unsigned char jac[96], unsigned char outx[32], unsigned char outy[32]) {
    BIGNUM *Z = BN_bin2bn(jac + 64, 32, nullptr);
    if (!Z) return false;
    if (BN_is_zero(Z)) { BN_free(Z); return false; }
    static const char *PHEX = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";
    BIGNUM *p = nullptr; BN_hex2bn(&p, PHEX);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *X = BN_bin2bn(jac, 32, nullptr), *Y = BN_bin2bn(jac + 32, 32, nullptr);
    BIGNUM *zi = BN_new(), *zi2 = BN_new(), *zi3 = BN_new(), *ax = BN_new(), *ay = BN_new();
    bool ok = false;
    if (BN_mod_inverse(zi, Z, p, ctx) && BN_mod_sqr(zi2, zi, p, ctx) &&
        BN_mod_mul(zi3, zi2, zi, p, ctx) && BN_mod_mul(ax, X, zi2, p, ctx) &&
        BN_mod_mul(ay, Y, zi3, p, ctx)) {
        BN_bn2binpad(ax, outx, 32); BN_bn2binpad(ay, outy, 32); ok = true;
    }
    BN_free(Z); BN_free(p); BN_free(X); BN_free(Y);
    BN_free(zi); BN_free(zi2); BN_free(zi3); BN_free(ax); BN_free(ay);
    BN_CTX_free(ctx);
    return ok;
}

struct TargetInfo {
    ChainKind chain = CHAIN_SOLANA;
    AddrType addr_type = ADDR_DEFAULT;
    std::string canonical; // normalized address string (or xpub pub:chain) for exact comparison
    bool is_xpub = false;  // match against an account extended public key
};



static const char *chain_name(ChainKind c) {
    switch (c) {
        case CHAIN_SOLANA: return "solana";
        case CHAIN_ETHEREUM: return "ethereum";
        case CHAIN_BITCOIN: return "bitcoin";
        case CHAIN_LITECOIN: return "litecoin";
        case CHAIN_DOGECOIN: return "dogecoin";
        case CHAIN_TRON: return "tron";
        case CHAIN_BITCOIN_CASH: return "bitcoin-cash";
        case CHAIN_COSMOS: return "cosmos";
        case CHAIN_OSMOSIS: return "osmosis";
        case CHAIN_AKASH: return "akash";
        case CHAIN_CELESTIA: return "celestia";
        case CHAIN_NEUTRON: return "neutron";
        case CHAIN_KAVA: return "kava";
        case CHAIN_TERRA: return "terra";
        case CHAIN_SECRET: return "secret";
        case CHAIN_CRONOS: return "crypto-org";
        case CHAIN_BNB_BEACON: return "bnb-beacon";
        case CHAIN_RIPPLE: return "ripple";
        case CHAIN_STELLAR: return "stellar";
        case CHAIN_SUI: return "sui";
        case CHAIN_APTOS: return "aptos";
        case CHAIN_NEAR: return "near";
    }
    return "unknown";
}

static const char *addr_type_name(AddrType t) {
    switch (t) {
        case ADDR_P2PKH: return "p2pkh";
        case ADDR_P2WPKH: return "p2wpkh";
        case ADDR_P2SH_P2WPKH: return "p2sh-p2wpkh";
        case ADDR_CASHADDR: return "cashaddr";
        default: return "default";
    }
}

static bool chain_is_ed25519(ChainKind c) {
    return c == CHAIN_SOLANA || c == CHAIN_STELLAR || c == CHAIN_SUI ||
           c == CHAIN_APTOS || c == CHAIN_NEAR;
}

static int chain_slip44(ChainKind c) {
    switch (c) {
        case CHAIN_SOLANA: return 501;
        case CHAIN_ETHEREUM: return 60;
        case CHAIN_BITCOIN: return 0;
        case CHAIN_LITECOIN: return 2;
        case CHAIN_DOGECOIN: return 3;
        case CHAIN_TRON: return 195;
        case CHAIN_BITCOIN_CASH: return 145;
        case CHAIN_COSMOS: case CHAIN_OSMOSIS: case CHAIN_AKASH:
        case CHAIN_CELESTIA: case CHAIN_NEUTRON: return 118;
        case CHAIN_KAVA: return 459;
        case CHAIN_TERRA: return 330;
        case CHAIN_SECRET: return 529;
        case CHAIN_CRONOS: return 394;
        case CHAIN_BNB_BEACON: return 714;
        case CHAIN_RIPPLE: return 144;
        case CHAIN_STELLAR: return 148;
        case CHAIN_SUI: return 784;
        case CHAIN_APTOS: return 637;
        case CHAIN_NEAR: return 397;
    }
    return 0;
}

static const char *chain_hrp(ChainKind c) {
    switch (c) {
        case CHAIN_COSMOS: return "cosmos";
        case CHAIN_OSMOSIS: return "osmo";
        case CHAIN_AKASH: return "akash";
        case CHAIN_CELESTIA: return "celestia";
        case CHAIN_NEUTRON: return "neutron";
        case CHAIN_KAVA: return "kava";
        case CHAIN_TERRA: return "terra";
        case CHAIN_SECRET: return "secret";
        case CHAIN_CRONOS: return "cro";
        case CHAIN_BNB_BEACON: return "bnb";
        default: return "";
    }
}

static int chain_wif_version(ChainKind c) {
    switch (c) {
        case CHAIN_BITCOIN: return 0x80;
        case CHAIN_BITCOIN_CASH: return 0x80;
        case CHAIN_LITECOIN: return 0xb0;
        case CHAIN_DOGECOIN: return 0x9e;
        default: return -1;
    }
}

static std::string default_path_for(ChainKind c, AddrType at) {
    char buf[64];
    int coin = chain_slip44(c);
    if (c == CHAIN_SOLANA) return "m/44'/501'/0'/0'";
    if (c == CHAIN_STELLAR || c == CHAIN_NEAR) {
        snprintf(buf, sizeof(buf), "m/44'/%d'/0'", coin);
        return buf;
    }
    if (c == CHAIN_SUI || c == CHAIN_APTOS) {
        snprintf(buf, sizeof(buf), "m/44'/%d'/0'/0'/0'", coin);
        return buf;
    }
    if (c == CHAIN_BITCOIN || c == CHAIN_LITECOIN || c == CHAIN_BITCOIN_CASH) {
        if (at == ADDR_P2PKH) {
            snprintf(buf, sizeof(buf), "m/44'/%d'/0'/0/0", coin);
            return buf;
        }
        if (at == ADDR_P2SH_P2WPKH) {
            snprintf(buf, sizeof(buf), "m/49'/%d'/0'/0/0", coin);
            return buf;
        }
        if (at == ADDR_CASHADDR) {
            snprintf(buf, sizeof(buf), "m/44'/%d'/0'/0/0", coin);
            return buf;
        }
        snprintf(buf, sizeof(buf), "m/84'/%d'/0'/0/0", coin);
        return buf;
    }
    snprintf(buf, sizeof(buf), "m/44'/%d'/0'/0/0", coin);
    return buf;
}

// Derive a secp256k1 address from the affine public key (X,Y, 32 bytes each,
// big-endian). Shared by the CPU path and the GPU-batched path so both produce
// identical results. Fills out.address, out.pub, out.pub_len.
bool secp_address_from_pub(ChainKind chain, AddrType addr_type,
                                  const uint8_t X[32], const uint8_t Y[32],
                                  DerivedResult &out) {
    if (chain == CHAIN_ETHEREUM || chain == CHAIN_TRON) {
        out.pub[0] = 0x04;
        memcpy(out.pub + 1, X, 32);
        memcpy(out.pub + 33, Y, 32);
        out.pub_len = 65;
        uint8_t hash[32];
        if (!keccak256(out.pub + 1, 64, hash)) return false;
        uint8_t addr[20];
        memcpy(addr, hash + 12, 20);
        if (chain == CHAIN_ETHEREUM) { out.address = "0x" + hex32(addr, 20); return true; }
        uint8_t payload[21];
        payload[0] = 0x41;
        memcpy(payload + 1, addr, 20);
        out.address = base58check_encode(payload, sizeof(payload));
        return true;
    }

    uint8_t cpub[33];
    cpub[0] = (uint8_t)(0x02 | (Y[31] & 1));
    memcpy(cpub + 1, X, 32);
    out.pub_len = 33;
    memcpy(out.pub, cpub, 33);
    uint8_t h160[20];
    if (!hash160(cpub, 33, h160)) return false;

    if (chain == CHAIN_RIPPLE) {
        uint8_t payload[21];
        payload[0] = 0x00;
        memcpy(payload + 1, h160, 20);
        out.address = base58check_encode_alpha(RPL58, payload, sizeof(payload));
        return true;
    }

    if (chain == CHAIN_BITCOIN || chain == CHAIN_LITECOIN || chain == CHAIN_DOGECOIN) {
        uint8_t legacy_ver = (chain == CHAIN_BITCOIN) ? 0x00 : (chain == CHAIN_LITECOIN ? 0x30 : 0x1e);
        uint8_t p2sh_ver = (chain == CHAIN_BITCOIN) ? 0x05 : 0x32;
        if (chain == CHAIN_DOGECOIN || addr_type == ADDR_P2PKH) {
            uint8_t payload[21];
            payload[0] = legacy_ver;
            memcpy(payload + 1, h160, 20);
            out.address = base58check_encode(payload, sizeof(payload));
            return true;
        }
        if (addr_type == ADDR_P2SH_P2WPKH) {
            uint8_t redeem[22];
            redeem[0] = 0x00; redeem[1] = 0x14;
            memcpy(redeem + 2, h160, 20);
            uint8_t sh[20];
            if (!hash160(redeem, sizeof(redeem), sh)) return false;
            uint8_t payload[21];
            payload[0] = p2sh_ver;
            memcpy(payload + 1, sh, 20);
            out.address = base58check_encode(payload, sizeof(payload));
            return true;
        }
        std::string hrp = (chain == CHAIN_LITECOIN) ? "ltc" : "bc";
        std::vector<uint8_t> prog(h160, h160 + 20);
        out.address = bech32_encode_segwit(hrp, prog);
        return true;
    }

    if (chain == CHAIN_BITCOIN_CASH) {
        if (addr_type == ADDR_P2PKH) {
            uint8_t payload[21];
            payload[0] = 0x00;
            memcpy(payload + 1, h160, 20);
            out.address = base58check_encode(payload, sizeof(payload));
        } else {
            out.address = cashaddr_encode("bitcoincash", 0, h160);
        }
        return true;
    }

    const char *hrp = chain_hrp(chain);
    if (hrp[0]) { out.address = bech32_encode_20(hrp, h160); return true; }
    return false;
}

static bool derive_chain(const unsigned char seed[64], ChainKind chain, AddrType addr_type,
                         const std::vector<PathStep> &path, const std::string &path_str,
                         DerivedResult &out, bool xpub_mode = false) {
    out.path = path_str;
    out.pub_len = 0;

    // xpub matching: derive the BIP32 node at `path` and emit its compressed
    // public key + chain code as the canonical string. secp256k1 chains only
    // (SLIP-0010 Ed25519 has no public/extended-key derivation).
    if (xpub_mode) {
        if (chain_is_ed25519(chain)) return false;
        unsigned char nkey[32], nchain[32];
        if (!bip32_derive_node(seed, path, nkey, nchain)) return false;
        unsigned char cpub[33]; size_t plen = 0;
        if (!secp_pubkey(nkey, cpub, sizeof(cpub), plen, true) || plen != 33) return false;
        out.pub_len = 33;
        memcpy(out.pub, cpub, 33);
        memcpy(out.priv, nkey, 32);
        out.address = hex32(cpub, 33) + ":" + hex32(nchain, 32);
        return true;
    }

    if (chain_is_ed25519(chain)) {
        unsigned char pub[32];
        if (!derive_solana_seed(seed, path, out.priv, pub)) return false;
        out.pub_len = 32;
        memcpy(out.pub, pub, 32);
        if (chain == CHAIN_SOLANA) { out.address = base58_encode(pub, 32); return true; }
        if (chain == CHAIN_STELLAR) { out.address = stellar_address(pub); return true; }
        if (chain == CHAIN_NEAR) { out.address = hex32(pub, 32); return true; }
        if (chain == CHAIN_SUI) {
            uint8_t msg[33]; msg[0] = 0; memcpy(msg + 1, pub, 32);
            uint8_t h[32];
            if (!blake2b_256(msg, sizeof(msg), h)) return false;
            out.address = "0x" + hex32(h, 32);
            return true;
        }
        if (chain == CHAIN_APTOS) {
            uint8_t msg[33]; memcpy(msg, pub, 32); msg[32] = 0;
            uint8_t h[32];
            if (!sha3_256(msg, sizeof(msg), h)) return false;
            out.address = "0x" + hex32(h, 32);
            return true;
        }
        return false;
    }

    if (!bip32_derive(seed, path, out.priv)) return false;
    unsigned char upub[65]; size_t plen = 0;
    if (!secp_pubkey(out.priv, upub, sizeof(upub), plen, false) || plen != 65) return false;
    return secp_address_from_pub(chain, addr_type, upub + 1, upub + 33, out);
}

// Build the entropy block + fixed checksum bits from a 12- or 24-word index
// array. Unknown positions must have value -1 (treated as zero bits).
static void build_entropy(const int *idx, int nwords, uint32_t words[8], uint32_t &checksum) {
    memset(words, 0, 8 * sizeof(uint32_t));
    int cs_bits = (nwords == 12) ? 4 : 8;
    int entropy_bits = nwords * 11 - cs_bits;
    for (int w = 0; w < nwords; ++w) {
        if (idx[w] < 0) continue;
        uint32_t v = (uint32_t)idx[w] & 0x7ffu;
        for (int bit = 0; bit < 11; ++bit) {
            int pos = w * 11 + bit;
            if (pos >= entropy_bits) break;
            if (v & (1u << (10 - bit))) {
                words[pos >> 5] |= 1u << (31 - (pos & 31));
            }
        }
    }
    uint32_t mask = (1u << cs_bits) - 1u;
    checksum = (idx[nwords - 1] >= 0) ? ((uint32_t)idx[nwords - 1] & mask) : 0u;
}

// True if a fully-specified 12/24 word-index array has a valid BIP-39 checksum.
static bool checksum_valid_idx(const int *idx, int nwords) {
    int cs_bits = (nwords == 12) ? 4 : 8;
    int ent_len = (nwords == 12) ? 16 : 32;
    uint32_t words[8];
    uint32_t expected_cs = 0;
    build_entropy(idx, nwords, words, expected_cs);
    unsigned char entropy[32];
    memset(entropy, 0, sizeof(entropy));
    for (int i = 0; i < ent_len / 4; ++i) {
        entropy[4 * i]     = (unsigned char)(words[i] >> 24);
        entropy[4 * i + 1] = (unsigned char)(words[i] >> 16);
        entropy[4 * i + 2] = (unsigned char)(words[i] >> 8);
        entropy[4 * i + 3] = (unsigned char)(words[i]);
    }
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(entropy, (size_t)ent_len, digest);
    unsigned int got_cs = (unsigned int)digest[0] >> (8 - cs_bits);
    return got_cs == expected_cs;
}

// Map one 11-bit word variable (at 0-based word position pos0) into the
// 32-bit entropy words used by the generic Metal kernel. A word spans at
// most two 32-bit entropy words.
static void build_field_map(int pos0, int entropy_bits, FieldMap &fm) {
    memset(&fm, 0, sizeof(fm));
    int p0 = pos0 * 11;
    int p1 = std::min(p0 + 10, entropy_bits - 1);
    if (p1 < p0) return;
    int seg = 0;
    for (int w = (p0 >> 5); w <= (p1 >> 5); ++w) {
        int start = std::max(p0, w * 32);
        int end = std::min(p1, w * 32 + 31);
        if (start > end) continue;
        int len = end - start + 1; // <= 11
        uint32_t shr = (uint32_t)(10 - (end - p0));
        uint32_t mask = (1u << len) - 1u;
        uint32_t shl = (uint32_t)(31 - (end - w * 32));
        if (seg == 0) {
            fm.w0 = (uint32_t)w; fm.shr0 = shr; fm.mask0 = mask; fm.shl0 = shl;
        } else if (seg == 1) {
            fm.w1 = (uint32_t)w; fm.shr1 = shr; fm.mask1 = mask; fm.shl1 = shl;
        }
        ++seg;
    }
}

struct SolverConfig {
    int nwords = 0;
    int cs_bits = 0;
    int base_idx[24];
    int pos_for_field[5];
    uint32_t base_words[8];
    uint32_t checksum = 0;
    uint32_t checksum_mask = 0;
    uint32_t ctr_shift[5] = {0, 0, 0, 0, 0};
    uint32_t var_cs_mask[5] = {0, 0, 0, 0, 0};
    FieldMap maps[5];
    int nvar = 0;
    uint64_t total = 0;
    // Per-blank candidate masks. When use_cand is false every blank spans all
    // 2048 words and the counter is decoded with bit shifts (fast path).
    bool use_cand = false;
    uint32_t cand_n[5] = {2048, 2048, 2048, 2048, 2048};
    uint32_t cand_off[5] = {0, 0, 0, 0, 0};
    uint64_t cand_stride[5] = {0, 0, 0, 0, 0};
    std::vector<uint16_t> cand_words; // concatenated candidate word-index lists
};

// Decode a counter value into the 12/24 word indices for the template.
static void fill_idx(uint64_t ctr, const SolverConfig &cfg, int idx[24]) {
    memcpy(idx, cfg.base_idx, sizeof(int) * 24);
    for (int g = 0; g < cfg.nvar; ++g) {
        uint32_t v;
        if (cfg.use_cand) {
            uint32_t fv = (uint32_t)((ctr / cfg.cand_stride[g]) % (uint64_t)cfg.cand_n[g]);
            v = cfg.cand_words[cfg.cand_off[g] + fv]; // actual 11-bit word index
        } else {
            v = (uint32_t)((ctr >> (11 * g)) & 0x7ffull);
        }
        idx[cfg.pos_for_field[g]] = (int)v;
    }
}

// Reconstruct phrase without allocation-heavy parsing.
static void phrase_into(uint64_t ctr, const SolverConfig &cfg, std::string &out) {
    int idx[24];
    fill_idx(ctr, cfg, idx);
    out.clear();
    for (int i = 0; i < cfg.nwords; ++i) {
        if (i) out.push_back(' ');
        out += g_words[idx[i]];
    }
}

static void print_found(const std::string &phrase, ChainKind chain, AddrType addr_type,
                        const std::string &path, const DerivedResult &d, bool quiet = false) {
    std::cout << "\n*** MATCH ***\n";
    std::cout << "chain:  " << chain_name(chain);
    if (chain == CHAIN_BITCOIN || chain == CHAIN_LITECOIN || chain == CHAIN_BITCOIN_CASH) {
        std::cout << " (" << addr_type_name(addr_type) << ")";
    }
    std::cout << "\n";
    std::cout << "phrase: " << phrase << "\n";
    std::cout << "path:   " << path << "\n";
    std::cout << "address: " << d.address << "\n";
    if (chain_is_ed25519(chain) && d.pub_len >= 32) {
        std::cout << "pubhex: " << hex32(d.pub, 32) << "\n";
        if (chain == CHAIN_SOLANA) {
            std::cout << "privkey(base58): " << base58_encode(d.priv, 32) << "\n";
        } else if (chain == CHAIN_STELLAR) {
            std::cout << "privkey(StrKey): " << stellar_secret(d.priv) << "\n";
        }
    } else if (d.pub_len > 0) {
        std::cout << "pubhex: " << hex32(d.pub, d.pub_len) << "\n";
        int wif = chain_wif_version(chain);
        if (wif >= 0) {
            unsigned char payload[34];
            payload[0] = (unsigned char)wif;
            memcpy(payload + 1, d.priv, 32);
            payload[33] = 0x01; // compressed public key marker
            std::cout << "privkey(WIF): " << base58check_encode(payload, sizeof(payload)) << "\n";
        }
    }
    std::cout << "privhex: " << hex32(d.priv, 32) << "\n";
    std::cout << std::flush;
    if (!quiet)
        std::cerr << "warning: output contains private keys and recovery material\n";
}

enum class OutputFormat {
    Text,
    Json,
    Jsonl,
    Csv
};

// Output destination for machine-readable command output.
// --output PATH opens the file with restrictive permissions (0600);
// the default is stdout.
class OutputTarget {
public:
    std::ostream* out;
    std::ofstream file;
    bool owns_file;
    OutputTarget() : out(&std::cout), owns_file(false) {}
    explicit OutputTarget(const std::string& path) {
        if (path.empty() || path == "-") {
            out = &std::cout;
            owns_file = false;
            return;
        }
        file.open(path, std::ios::binary | std::ios::trunc);
        if (!file) {
            std::cerr << "Cannot open output file: " << path << "\n";
            std::exit(1);
        }
        chmod(path.c_str(), 0600);
        out = &file;
        owns_file = true;
    }
    ~OutputTarget() {
        if (owns_file) file.close();
    }
};

static std::string json_escape(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", (unsigned)c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

static void write_phrase_text(std::ostream& os, const std::string& phrase) {
    os << phrase << "\n";
}

static void write_phrase_jsonl(std::ostream& os, const std::string& phrase) {
    os << "{\"type\":\"mnemonic\",\"words\":\"" << json_escape(phrase) << "\"}" << "\n";
}

static void write_phrases_json(std::ostream& os, const std::vector<std::string>& phrases) {
    os << "[";
    for (size_t i = 0; i < phrases.size(); ++i) {
        if (i) os << ",";
        os << "{\"type\":\"mnemonic\",\"words\":\"" << json_escape(phrases[i]) << "\"}";
    }
    os << "]" << "\n";
}

static void write_phrase_csv(std::ostream& os, const std::string& phrase) {
    os << phrase << "\n";
}

struct Options {
    std::string mode;
    std::string target;
    std::string phrase;
    std::string passphrase;
    bool ask_passphrase = false;
    bool interactive = false;
    std::string checkpoint;
    std::string tmpl;
    std::string chain;
    std::string address_type;
    std::vector<std::string> paths;
    uint64_t start = 0;
    bool have_count = false;
    uint64_t count = 0;
    uint64_t limit = 10;
    bool have_limit = false;
    double seconds = 0;
    uint64_t batch = 0;
    uint64_t capacity = 0;
    uint32_t grid_threads = 65536;
    uint32_t tg_size = 256;
    bool quiet = false;
    bool info = false;       // print template candidate count and exit
    bool cpu_pbkdf2 = false; // target mode: force CPU PBKDF2 instead of Metal
    bool forever = false;    // generate mode: run until interrupted / --seconds
    int word_count = 0; // generate mode: 12 or 24
    std::string bag;    // anagram mode: pool of words to permute over the blanks
    std::string xpub;   // target: match against an account extended public key
    uint32_t gap = 0;   // target: also try address indices 0..gap (last path element)
    std::string wordlist;  // --wordlist PATH: use PATH instead of <exe-dir>/english.txt
    std::string backend = "auto"; // auto|cpu|metal
    OutputFormat format = OutputFormat::Text;
    std::string output = "-";
    std::string input = "";
    int entropy = 0;
    uint64_t seed = 0;
    bool have_seed = false;
};

static void usage(const char *argv0) {
    std::cerr
        << "Usage:\n"
        << "  " << argv0 << " target (--target <ADDRESS> | --xpub <KEY>) --template STR [--chain NAME] [options]\n"
        << "  " << argv0 << " scan   --template STR [--limit N] [--count N] [--seconds S] [--batch N]\n"
        << "  " << argv0 << " anagram  --target <ADDRESS> --bag \"<words>\" [--template STR] [--chain NAME]\n"
        << "  " << argv0 << " generate --words 12|24 [--count N] [--limit N] [--start N] [--forever]\n"
        << "  " << argv0 << " derive --phrase \"12 or 24 words\" [--passphrase STR] [--chain NAME] --path PATH\n"
        << "  " << argv0 << " derive --interactive [--passphrase] [--chain NAME] --path PATH\n"
        << "  " << argv0 << " check  --phrase \"12 or 24 words\" [--passphrase STR]\n\n"
        << "Options:\n"
        << "  --phrase STR       BIP-39 mnemonic (12 or 24 words; Unicode NFKD normalized)\n"
        << "  --interactive      prompt for the mnemonic without terminal echo (derive/check)\n"
        << "  --passphrase STR   optional BIP-39 passphrase (NFKD normalized; empty by default).\n"
        << "                     Wrong passphrases are valid and produce a different wallet.\n"
        << "  --ask-passphrase   prompt for the passphrase without terminal echo (also bare\n"
        << "                     --passphrase with no value)\n"
        << "  --checkpoint PATH  save/resume scan/target progress. The file stores public\n"
        << "                     configuration metadata plus a SHA-256 configuration hash;\n"
        << "                     it never stores phrases, passphrases, or keys.\n"
        << "  --template STR     12- or 24-word template (required for scan/target). Each token:\n"
        << "                       word         a fixed BIP-39 word\n"
        << "                       ? / _ / *    a blank over all 2048 words\n"
        << "                       str* *er c?t a glob blank ('*' any run, '?' one char)\n"
        << "                       re:^pa.k$    a regex blank (full match over the wordlist)\n"
        << "                       ~word ~~word a fuzzy blank (edit distance <=1, <=2 for a typo)\n"
        << "                       [a|b|c]      a blank over just these words (',' also allowed)\n"
        << "                     Up to 5 blanks; masks shrink the search to the product of their sizes.\n"
        << "  --chain NAME       solana | ethereum | bitcoin | litecoin | dogecoin | tron |\n"
        << "                     bitcoin-cash | cosmos | osmosis | akash | celestia | neutron |\n"
        << "                     kava | terra | secret | crypto-org | bnb-beacon | ripple |\n"
        << "                     stellar | sui | aptos | near (auto-detected from target)\n"
        << "  --address-type T   bitcoin/litecoin: p2pkh | p2wpkh | p2sh-p2wpkh | cashaddr\n"
        << "  --xpub KEY         match an account extended public key instead of an address\n"
        << "                     (secp256k1 chains; default node m/44'/<coin>'/0', override --path).\n"
        << "                     `derive` prints a phrase's account-xpub for use here.\n"
        << "  --gap N            also try the last path element at indices 0..N (unknown index)\n"
        << "  --path PATH        derivation path, repeatable (chain-specific default)\n"
        << "  --start N          starting counter (default 0)\n"
        << "  --count N          number of counter values to search/generate\n"
        << "  --limit N          stop after N phrases (scan/generate; default 10 for scan)\n"
        << "  --forever          generate: run until interrupted (ignores --count/--limit)\n"
        << "  --seconds S        stop after S seconds\n"
        << "  --batch N          candidates per GPU dispatch (auto by default)\n"
        << "  --capacity N       checksum-match buffer size (auto by default)\n"
        << "  --threads N        threads in grid (default 65536)\n"
        << "  --cpu-pbkdf2       target mode: force the pure-CPU derivation path\n"
        << "                     (secp256k1 chains default to GPU EC + CPU PBKDF2)\n"
        << "  --backend NAME     compute backend: auto|cpu|metal|vulkan|cuda|opencl (default: auto)\n"
        << "  --wordlist PATH    use PATH instead of <exe-dir>/wordlists/english.txt\n"
        << "                     (bare language names also work, e.g. --wordlist spanish;\n"
        << "                     the wordlists are bundled in <exe-dir>/wordlists) or any\n"
        << "                     2048-word BIP-39 wordlist file) from\n"
        << "                     https://github.com/bitcoin/bips under bip-0039/\n"
        << "  --format text|json|jsonl|csv   output format (generate; default text)\n"
        << "  --output PATH|-                 output file or stdout (default -)\n"
        << "  --entropy 128|256               entropy bits for generate (implies --words 12|24)\n"
        << "  --language NAME                BIP-39 wordlist language (english, spanish, ...)\n"
        << "  --seed N                       reproducible generation start counter\n"
        << "  --input PATH|-                 read one phrase for check from input\n"
        << "  --quiet            suppress progress lines\n"
        << "  --info             print the template's candidate count and exit\n"
        << "\nSecurity: command-line --phrase/--passphrase values can appear in shell\n"
        << "history and process listings; prefer --interactive and --ask-passphrase.\n"
        << "Output from derive/target contains recovery phrases and private keys.\n";
}

// Classify one template token. Returns:
//   0  unconstrained blank (?, _, *)      -> `list` empty
//   1  constrained blank                  -> `list` = sorted-unique candidate word indices
//   2  fixed word                         -> `widx` set
//  -1  error                              -> `msg` set
//
// Mask syntax for a constrained blank:
//   [gear|motor|strike]   explicit list, separated by '|' or ','
//   str*  *er  c*t  c??t  glob: '*' matches any run, '?' matches one character
//   re:<regex>            full-match regex over the wordlist (e.g. re:^pa.k$)
//
// Collect every wordlist entry whose whole word matches `rx`.
static int collect_matches(const std::regex &rx, std::vector<uint16_t> &list,
                           const std::string &desc, std::string &msg) {
    std::set<uint16_t> seen;
    for (size_t i = 0; i < g_words.size(); ++i)
        if (std::regex_match(g_words[i], rx)) seen.insert((uint16_t)i);
    if (seen.empty()) { msg = "no BIP-39 word matches " + desc; return -1; }
    list.assign(seen.begin(), seen.end());
    return 1;
}

// Levenshtein distance, early-exit once it exceeds `cap`.
static int edit_distance_capped(const std::string &a, const std::string &b, int cap) {
    int la = (int)a.size(), lb = (int)b.size();
    if (std::abs(la - lb) > cap) return cap + 1;
    std::vector<int> prev(lb + 1), cur(lb + 1);
    for (int j = 0; j <= lb; ++j) prev[j] = j;
    for (int i = 1; i <= la; ++i) {
        cur[0] = i;
        int rowmin = cur[0];
        for (int j = 1; j <= lb; ++j) {
            int cost = (a[i - 1] == b[j - 1]) ? 0 : 1;
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost});
            rowmin = std::min(rowmin, cur[j]);
        }
        if (rowmin > cap) return cap + 1;
        std::swap(prev, cur);
    }
    return prev[lb];
}

static int classify_token(const std::string &t, std::vector<uint16_t> &list,
                          int &widx, std::string &msg) {
    list.clear();
    widx = -1;
    if (t == "?" || t == "_" || t == "*") return 0;

    // Fuzzy mask: ~word (edit distance <= 1), ~~word (edit distance <= 2).
    if (!t.empty() && t[0] == '~') {
        int cap = 1;
        size_t p = 0;
        while (p < t.size() && t[p] == '~') { ++p; }
        cap = (int)p;                       // number of leading '~'
        if (cap > 3) cap = 3;
        std::string base = to_nfkd(t.substr(p));
        ScopedSecureString base_guard(&base);
        if (base.empty()) { msg = "fuzzy mask needs a word after '~': " + t; return -1; }
        std::set<uint16_t> seen;
        for (size_t i = 0; i < g_words.size(); ++i)
            if (edit_distance_capped(base, g_words[i], cap) <= cap) seen.insert((uint16_t)i);
        if (seen.empty()) { msg = "no BIP-39 word within edit distance " + std::to_string(cap)
                                  + " of \"" + base + "\""; return -1; }
        list.assign(seen.begin(), seen.end());
        return 1;
    }

    // Explicit candidate list: [a|b|c] or [a,b,c].
    if (t.size() >= 2 && t.front() == '[' && t.back() == ']') {
        std::string inner = t.substr(1, t.size() - 2);
        std::vector<std::string> parts;
        std::string cur;
        for (char c : inner) {
            if (c == '|' || c == ',') { if (!cur.empty()) parts.push_back(cur); cur.clear(); }
            else cur.push_back(c);
        }
        if (!cur.empty()) parts.push_back(cur);
        if (parts.empty()) { msg = "empty candidate list " + t; return -1; }
        std::set<uint16_t> seen;
        for (auto &w : parts) {
            std::string nw = to_nfkd(w);
            auto it = g_index.find(nw);
            secure_wipe_string(nw);
            if (it == g_index.end()) { msg = "not a BIP-39 word in list: " + w; return -1; }
            seen.insert((uint16_t)it->second);
        }
        list.assign(seen.begin(), seen.end());
        return 1;
    }

    // Explicit regex: re:<pattern> (full match).
    if (t.rfind("re:", 0) == 0) {
        std::string pat = t.substr(3);
        try {
            std::regex rx(pat, std::regex::ECMAScript);
            return collect_matches(rx, list, "regex /" + pat + "/", msg);
        } catch (const std::exception &) { msg = "invalid regex: " + pat; return -1; }
    }

    // Glob mask: any token containing '*' or '?' ('*' = any run, '?' = one char).
    if (t.find('*') != std::string::npos || t.find('?') != std::string::npos) {
        std::string rpat;
        for (char c : t) {
            if (c == '*') rpat += ".*";
            else if (c == '?') rpat += '.';
            else if (std::isalnum((unsigned char)c)) rpat += c;
            else if (std::strchr("\\.^$+()[]{}", c)) { rpat += '\\'; rpat += c; }
            else rpat += c;  // other literal characters (e.g. accented letters)
        }
        try {
            std::regex rx(rpat, std::regex::ECMAScript);
            return collect_matches(rx, list, "pattern \"" + t + "\"", msg);
        } catch (const std::exception &) { msg = "invalid pattern: " + t; return -1; }
    }

    std::string nt = to_nfkd(t);
    auto it = g_index.find(nt);
    if (it == g_index.end()) {
        msg = "not a BIP-39 word in list: " + t;
        secure_wipe_string(nt);
        return -1;
    }
    widx = it->second;
    secure_wipe_string(nt);
    return 2;
}

static bool parse_template_config(const Options &opt, SolverConfig &cfg, bool &all_fixed) {
    if (opt.tmpl.empty()) {
        std::cerr << "scan/target need --template with 12 or 24 words (use ? for blanks)\n";
        return false;
    }
    memset(cfg.base_idx, 0xff, sizeof(cfg.base_idx));
    std::vector<uint16_t> blank_cands[24]; // per position; empty == unconstrained
    bool blank_constrained[24] = {false};
    {
        std::string tmpl_norm = to_nfkd(opt.tmpl);
        std::istringstream iss(tmpl_norm);
        std::vector<std::string> toks;
        ScopedSecureStrings toks_guard(&toks);
        std::string tok;
        while (iss >> tok) toks.push_back(tok);
        secure_wipe_string(tok);
        secure_wipe_string(tmpl_norm);
        if (toks.size() != 12 && toks.size() != 24) {
            std::cerr << "--template needs 12 or 24 tokens, got " << toks.size() << "\n";
            return false;
        }
        int nwords = (int)toks.size();
        cfg.nwords = nwords;
        for (int i = 0; i < nwords; ++i) {
            std::vector<uint16_t> list;
            int widx = -1;
            std::string msg;
            int kind = classify_token(toks[i], list, widx, msg);
            if (kind < 0) {
                std::cerr << "--template position " << (i + 1) << ": " << msg << "\n";
                return false;
            } else if (kind == 2) {
                cfg.base_idx[i] = widx;        // fixed word
            } else {
                cfg.base_idx[i] = -1;          // blank (constrained or not)
                if (kind == 1) { blank_cands[i] = std::move(list); blank_constrained[i] = true; }
            }
        }
    }

    cfg.cs_bits = (cfg.nwords == 12) ? 4 : 8;
    cfg.checksum_mask = (1u << cfg.cs_bits) - 1u;

    cfg.nvar = 0;
    memset(cfg.maps, 0, sizeof(cfg.maps));
    memset(cfg.var_cs_mask, 0, sizeof(cfg.var_cs_mask));
    bool any_constrained = false;
    for (int i = 0; i < cfg.nwords; ++i) {
        if (cfg.base_idx[i] < 0) {
            if (cfg.nvar >= 5) {
                std::cerr << "At most 5 unknown words are supported (11-bit counter per blank)\n";
                return false;
            }
            cfg.pos_for_field[cfg.nvar] = i;
            cfg.ctr_shift[cfg.nvar] = (uint32_t)(11 * cfg.nvar);
            if (blank_constrained[i]) any_constrained = true;
            ++cfg.nvar;
        }
    }

    build_entropy(cfg.base_idx, cfg.nwords, cfg.base_words, cfg.checksum);
    int entropy_bits = cfg.nwords * 11 - cfg.cs_bits;
    for (int g = 0; g < cfg.nvar; ++g) {
        int pos0 = cfg.pos_for_field[g];
        build_field_map(pos0, entropy_bits, cfg.maps[g]);
        cfg.var_cs_mask[g] = (pos0 == cfg.nwords - 1) ? cfg.checksum_mask : 0u;
    }

    // Build the candidate tables. When no blank is constrained, keep the fast
    // bit-shift path (use_cand=false) and the full 2^(11*nvar) space. Otherwise
    // each blank g has radix cand_n[g] and the counter is mixed-radix with field
    // 0 changing fastest, so the space is exactly the product of the radices.
    cfg.use_cand = any_constrained;
    cfg.cand_words.clear();
    if (!cfg.use_cand) {
        cfg.total = (cfg.nvar == 0) ? 1ull : (1ull << (11 * cfg.nvar));
    } else {
        uint64_t stride = 1;
        for (int g = 0; g < cfg.nvar; ++g) {
            int pos = cfg.pos_for_field[g];
            std::vector<uint16_t> &list = blank_cands[pos];
            if (!blank_constrained[pos]) {   // unconstrained blank -> all 2048 words
                list.resize(2048);
                for (int w = 0; w < 2048; ++w) list[w] = (uint16_t)w;
            }
            cfg.cand_off[g] = (uint32_t)cfg.cand_words.size();
            cfg.cand_n[g] = (uint32_t)list.size();
            cfg.cand_stride[g] = stride;
            cfg.cand_words.insert(cfg.cand_words.end(), list.begin(), list.end());
            stride *= cfg.cand_n[g];
        }
        cfg.total = (cfg.nvar == 0) ? 1ull : stride; // product of all radices
    }

    all_fixed = (cfg.nvar == 0);
    return true;
}

static bool parse_chain_name(const std::string &s, ChainKind &out) {
    std::string t = lower_str(s);
    if (t == "solana" || t == "sol") { out = CHAIN_SOLANA; return true; }
    if (t == "ethereum" || t == "eth" || t == "evm") { out = CHAIN_ETHEREUM; return true; }
    if (t == "bitcoin" || t == "btc") { out = CHAIN_BITCOIN; return true; }
    if (t == "litecoin" || t == "ltc") { out = CHAIN_LITECOIN; return true; }
    if (t == "dogecoin" || t == "doge") { out = CHAIN_DOGECOIN; return true; }
    if (t == "tron" || t == "trx") { out = CHAIN_TRON; return true; }
    if (t == "bitcoin-cash" || t == "bitcoincash" || t == "bch") { out = CHAIN_BITCOIN_CASH; return true; }
    if (t == "cosmos" || t == "atom") { out = CHAIN_COSMOS; return true; }
    if (t == "osmosis" || t == "osmo") { out = CHAIN_OSMOSIS; return true; }
    if (t == "akash" || t == "akt") { out = CHAIN_AKASH; return true; }
    if (t == "celestia" || t == "tia") { out = CHAIN_CELESTIA; return true; }
    if (t == "neutron" || t == "ntrn") { out = CHAIN_NEUTRON; return true; }
    if (t == "kava") { out = CHAIN_KAVA; return true; }
    if (t == "terra" || t == "luna") { out = CHAIN_TERRA; return true; }
    if (t == "secret" || t == "scrt") { out = CHAIN_SECRET; return true; }
    if (t == "crypto-org" || t == "cronos-pos" || t == "cro") { out = CHAIN_CRONOS; return true; }
    if (t == "bnb-beacon" || t == "bnb") { out = CHAIN_BNB_BEACON; return true; }
    if (t == "ripple" || t == "xrp") { out = CHAIN_RIPPLE; return true; }
    if (t == "stellar" || t == "xlm") { out = CHAIN_STELLAR; return true; }
    if (t == "sui") { out = CHAIN_SUI; return true; }
    if (t == "aptos" || t == "apt") { out = CHAIN_APTOS; return true; }
    if (t == "near" || t == "near-protocol") { out = CHAIN_NEAR; return true; }
    return false;
}

static bool parse_addr_type(const std::string &s, AddrType &out) {
    std::string t = lower_str(s);
    if (t == "default") { out = ADDR_DEFAULT; return true; }
    if (t == "p2pkh" || t == "legacy") { out = ADDR_P2PKH; return true; }
    if (t == "p2wpkh" || t == "bech32" || t == "segwit" || t == "native-segwit") { out = ADDR_P2WPKH; return true; }
    if (t == "p2sh-p2wpkh" || t == "p2sh" || t == "nested-segwit" || t == "bip49") { out = ADDR_P2SH_P2WPKH; return true; }
    if (t == "cashaddr") { out = ADDR_CASHADDR; return true; }
    return false;
}

static bool looks_like_hex32(const std::string &s) {
    std::string t = s;
    if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    if (t.size() != 64) return false;
    for (char c : t) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

static bool looks_like_hex64(const std::string &s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

// Returns true if this look is one of the known Cosmos-family bech32 HRPs.
static bool known_cosmos_hrp(const std::string &hrp, ChainKind &out) {
    if (hrp == "cosmos") { out = CHAIN_COSMOS; return true; }
    if (hrp == "osmo") { out = CHAIN_OSMOSIS; return true; }
    if (hrp == "akash") { out = CHAIN_AKASH; return true; }
    if (hrp == "celestia") { out = CHAIN_CELESTIA; return true; }
    if (hrp == "neutron") { out = CHAIN_NEUTRON; return true; }
    if (hrp == "kava") { out = CHAIN_KAVA; return true; }
    if (hrp == "terra") { out = CHAIN_TERRA; return true; }
    if (hrp == "secret") { out = CHAIN_SECRET; return true; }
    if (hrp == "cro") { out = CHAIN_CRONOS; return true; }
    if (hrp == "bnb") { out = CHAIN_BNB_BEACON; return true; }
    return false;
}

static bool detect_chain_from_target(const std::string &target, ChainKind &chain, AddrType &addr_type) {
    unsigned char eth_tmp[20];
    if (parse_eth_address(target, eth_tmp)) {
        chain = CHAIN_ETHEREUM;
        addr_type = ADDR_DEFAULT;
        return true;
    }

    // NEAR implicit account: 64 hex chars, no prefix.
    if (looks_like_hex64(target)) {
        chain = CHAIN_NEAR;
        addr_type = ADDR_DEFAULT;
        return true;
    }

    std::string low = lower_str(target);
    if (low.rfind("bitcoincash:", 0) == 0) {
        chain = CHAIN_BITCOIN_CASH;
        addr_type = ADDR_CASHADDR;
        return true;
    }
    if (low.rfind("bc1", 0) == 0) {
        chain = CHAIN_BITCOIN;
        addr_type = ADDR_P2WPKH;
        return true;
    }
    if (low.rfind("ltc1", 0) == 0) {
        chain = CHAIN_LITECOIN;
        addr_type = ADDR_P2WPKH;
        return true;
    }

    // Stellar
    if (target.size() == 56 && (target[0] == 'G' || target[0] == 'g')) {
        uint8_t pub[32];
        if (stellar_decode_pub(target, pub)) {
            chain = CHAIN_STELLAR;
            addr_type = ADDR_DEFAULT;
            return true;
        }
    }

    // Cosmos-family bech32
    {
        std::string hrp;
        if (bech32_extract_hrp(target, hrp)) {
            ChainKind c;
            if (known_cosmos_hrp(hrp, c)) {
                uint8_t h20[20];
                if (bech32_decode_20(target, hrp, h20)) {
                    chain = c;
                    addr_type = ADDR_DEFAULT;
                    return true;
                }
            }
        }
    }

    // Ripple (custom alphabet base58check)
    {
        std::vector<unsigned char> payload;
        if (base58check_decode_alpha(RPL58, target, payload) && payload.size() == 21 &&
            payload[0] == 0x00) {
            chain = CHAIN_RIPPLE;
            addr_type = ADDR_DEFAULT;
            return true;
        }
    }

    // Base58Check chains (Bitcoin/Litecoin/Dogecoin/Tron).
    {
        std::vector<unsigned char> payload;
        if (base58check_decode(target, payload) && payload.size() == 21) {
            switch (payload[0]) {
                case 0x00: chain = CHAIN_BITCOIN; addr_type = ADDR_P2PKH; return true;
                case 0x05: chain = CHAIN_BITCOIN; addr_type = ADDR_P2SH_P2WPKH; return true;
                case 0x30: chain = CHAIN_LITECOIN; addr_type = ADDR_P2PKH; return true;
                case 0x32: chain = CHAIN_LITECOIN; addr_type = ADDR_P2SH_P2WPKH; return true;
                case 0x1e: chain = CHAIN_DOGECOIN; addr_type = ADDR_P2PKH; return true;
                case 0x41: chain = CHAIN_TRON; addr_type = ADDR_DEFAULT; return true;
                default: break;
            }
        }
    }

    // Legacy-looking addresses with broken checksums: report as the obvious
    // coin so validation can produce a clear error instead of a Solana fallback.
    if (target.size() >= 26 && target.size() <= 35) {
        char c0 = target[0];
        if (c0 == '1') { chain = CHAIN_BITCOIN; addr_type = ADDR_P2PKH; return true; }
        if (c0 == '3') { chain = CHAIN_BITCOIN; addr_type = ADDR_P2SH_P2WPKH; return true; }
        if (c0 == 'L') { chain = CHAIN_LITECOIN; addr_type = ADDR_P2PKH; return true; }
        if (c0 == 'M') { chain = CHAIN_LITECOIN; addr_type = ADDR_P2SH_P2WPKH; return true; }
        if (c0 == 'D') { chain = CHAIN_DOGECOIN; addr_type = ADDR_P2PKH; return true; }
        if (c0 == 'T') { chain = CHAIN_TRON; addr_type = ADDR_DEFAULT; return true; }
        if (c0 == 'r' || c0 == 'R') { chain = CHAIN_RIPPLE; addr_type = ADDR_DEFAULT; return true; }
    }

    unsigned char sol_tmp[32];
    if (base58_decode32(target, sol_tmp)) {
        chain = CHAIN_SOLANA;
        addr_type = ADDR_DEFAULT;
        return true;
    }
    return false;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex_leftpad(const std::string &s, uint8_t out[32]) {
    std::string t = s;
    if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    if (t.empty() || t.size() > 64 || (t.size() & 1)) return false;
    for (char c : t) if (hex_val(c) < 0) return false;
    memset(out, 0, 32);
    int off = 64 - (int)t.size();
    for (size_t i = 0; i < t.size(); i += 2) {
        out[off + i / 2] = (uint8_t)((hex_val(t[i]) << 4) | hex_val(t[i + 1]));
    }
    return true;
}

static std::string upper_str(std::string s) {
    for (char &c : s) c = (char)std::toupper((unsigned char)c);
    return s;
}

static bool validate_and_normalize_target(ChainKind chain, AddrType addr_type,
                                          const std::string &target, std::string &canonical) {
    canonical.clear();
    if (chain == CHAIN_SOLANA) {
        uint8_t tmp[32];
        if (!base58_decode32(target, tmp)) {
            std::cerr << "Invalid Solana base58 public key: " << target << "\n";
            return false;
        }
        canonical = target;
        return true;
    }
    if (chain == CHAIN_ETHEREUM) {
        uint8_t a[20];
        if (!parse_eth_address(target, a)) {
            std::cerr << "Invalid Ethereum address (need 0x + 40 hex chars): " << target << "\n";
            return false;
        }
        canonical = "0x" + hex32(a, 20);
        return true;
    }
    if (chain == CHAIN_TRON) {
        std::vector<uint8_t> payload;
        if (!base58check_decode(target, payload) || payload.size() != 21 || payload[0] != 0x41) {
            std::cerr << "Invalid Tron address: " << target << "\n";
            return false;
        }
        canonical = target;
        return true;
    }
    if (chain == CHAIN_BITCOIN || chain == CHAIN_LITECOIN || chain == CHAIN_DOGECOIN) {
        if (addr_type == ADDR_P2WPKH) {
            std::string hrp = (chain == CHAIN_LITECOIN) ? "ltc" : "bc";
            std::vector<uint8_t> prog;
            if (!bech32_decode_p2wpkh(target, hrp, prog)) {
                std::cerr << "Invalid p2wpkh address (need valid " << hrp << "1 address): "
                          << target << "\n";
                return false;
            }
            canonical = lower_str(target);
            return true;
        }
        uint8_t want;
        if (chain == CHAIN_BITCOIN) want = (addr_type == ADDR_P2PKH) ? 0x00 : 0x05;
        else if (chain == CHAIN_LITECOIN) want = (addr_type == ADDR_P2PKH) ? 0x30 : 0x32;
        else want = 0x1e;
        std::vector<uint8_t> payload;
        if (!base58check_decode(target, payload) || payload.size() != 21 || payload[0] != want) {
            std::cerr << "Invalid " << chain_name(chain) << " "
                      << addr_type_name(addr_type) << " address: " << target << "\n";
            return false;
        }
        canonical = target;
        return true;
    }
    if (chain == CHAIN_BITCOIN_CASH) {
        if (addr_type == ADDR_P2PKH) {
            std::vector<uint8_t> payload;
            if (!base58check_decode(target, payload) || payload.size() != 21 || payload[0] != 0x00) {
                std::cerr << "Invalid Bitcoin Cash legacy address: " << target << "\n";
                return false;
            }
            canonical = target;
        } else {
            int type;
            uint8_t hash[20];
            if (!cashaddr_decode(target, "bitcoincash", type, hash) || type != 0) {
                std::cerr << "Invalid Bitcoin Cash cashaddr (need bitcoincash:q...): "
                          << target << "\n";
                return false;
            }
            canonical = lower_str(target);
        }
        return true;
    }
    {
        const char *hrp = chain_hrp(chain);
        if (hrp[0]) {
            uint8_t h20[20];
            if (!bech32_decode_20(target, hrp, h20)) {
                std::cerr << "Invalid " << chain_name(chain) << " address (need "
                          << hrp << "1...): " << target << "\n";
                return false;
            }
            canonical = lower_str(target);
            return true;
        }
    }
    if (chain == CHAIN_RIPPLE) {
        std::vector<uint8_t> payload;
        if (!base58check_decode_alpha(RPL58, target, payload) || payload.size() != 21 ||
            payload[0] != 0x00) {
            std::cerr << "Invalid Ripple address: " << target << "\n";
            return false;
        }
        canonical = target;
        return true;
    }
    if (chain == CHAIN_STELLAR) {
        uint8_t pub[32];
        if (!stellar_decode_pub(target, pub)) {
            std::cerr << "Invalid Stellar address (need G...): " << target << "\n";
            return false;
        }
        canonical = upper_str(target);
        return true;
    }
    if (chain == CHAIN_SUI || chain == CHAIN_APTOS) {
        uint8_t bytes[32];
        if (!parse_hex_leftpad(target, bytes)) {
            std::cerr << "Invalid " << chain_name(chain) << " address (need 0x + hex): "
                      << target << "\n";
            return false;
        }
        canonical = "0x" + hex32(bytes, 32);
        return true;
    }
    if (chain == CHAIN_NEAR) {
        std::string t = target;
        if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
        if (t.size() != 64) {
            std::cerr << "Invalid NEAR address (need 64 hex chars): " << target << "\n";
            return false;
        }
        for (char c : t) if (hex_val(c) < 0) {
            std::cerr << "Invalid NEAR address (need 64 hex chars): " << target << "\n";
            return false;
        }
        canonical = lower_str(t);
        return true;
    }
    std::cerr << "No target validation for chain " << chain_name(chain) << "\n";
    return false;
}

// Resolve chain, address type, paths, and (when target_required) parse the target.
static bool resolve_chain_config(const Options &opt, bool target_required, ChainKind &chain,
                                 AddrType &addr_type, TargetInfo &target,
                                 std::vector<std::vector<PathStep>> &paths,
                                 std::vector<std::string> &path_strs) {
    bool chain_explicit = !opt.chain.empty();
    if (chain_explicit) {
        if (!parse_chain_name(opt.chain, chain)) {
            std::cerr << "Unknown --chain: " << opt.chain
                      << " (see --help for the supported chains)\n";
            return false;
        }
    } else if (target_required && !opt.xpub.empty()) {
        chain = CHAIN_BITCOIN; // xpub without --chain: default to Bitcoin
    } else if (target_required) {
        bool has_0x = opt.target.size() >= 2 && opt.target[0] == '0' &&
                      (opt.target[1] == 'x' || opt.target[1] == 'X');
        if (has_0x && looks_like_hex32(opt.target)) {
            std::cerr << "32-byte hex address is ambiguous between Sui and Aptos; "
                         "pass --chain sui or --chain aptos\n";
            return false;
        }
        if (!detect_chain_from_target(opt.target, chain, addr_type)) {
            std::cerr << "Could not detect chain from target address: " << opt.target
                      << "\nPass --chain <name> explicitly (see --help).\n";
            return false;
        }
    } else {
        chain = CHAIN_SOLANA;
    }

    bool multi_type = (chain == CHAIN_BITCOIN || chain == CHAIN_LITECOIN || chain == CHAIN_BITCOIN_CASH);
    if (multi_type) {
        if (!opt.address_type.empty()) {
            if (!parse_addr_type(opt.address_type, addr_type)) {
                std::cerr << "Unknown --address-type: " << opt.address_type
                          << " (use p2pkh, p2wpkh, p2sh-p2wpkh, or cashaddr)\n";
                return false;
            }
        } else if (target_required) {
            // Detection already set addr_type from the target format.
        } else {
            addr_type = (chain == CHAIN_BITCOIN_CASH) ? ADDR_CASHADDR : ADDR_P2WPKH;
        }
        // Validate the chosen type is allowed for this chain.
        bool ok = false;
        if (chain == CHAIN_BITCOIN_CASH) {
            ok = (addr_type == ADDR_CASHADDR || addr_type == ADDR_P2PKH);
        } else {
            ok = (addr_type == ADDR_P2PKH || addr_type == ADDR_P2WPKH || addr_type == ADDR_P2SH_P2WPKH);
        }
        if (!ok) {
            std::cerr << "--address-type " << addr_type_name(addr_type)
                      << " not supported for " << chain_name(chain) << "\n";
            return false;
        }
    } else {
        if (!opt.address_type.empty()) {
            std::cerr << "--address-type is only valid for bitcoin, litecoin, and bitcoin-cash\n";
            return false;
        }
        addr_type = ADDR_DEFAULT;
    }

    bool xpub_mode = target_required && !opt.xpub.empty();
    path_strs = opt.paths;
    if (path_strs.empty()) {
        if (xpub_mode) {
            // Default to the BIP44 account node m/44'/<coin>'/0'. For ypub/zpub
            // (BIP49/84) or other layouts, pass --path explicitly.
            int coin = chain_slip44(chain);
            path_strs.push_back("m/44'/" + std::to_string(coin) + "'/0'");
        } else {
            path_strs.push_back(default_path_for(chain, addr_type));
        }
    }
    paths.clear();
    for (const auto &ps : path_strs) {
        std::vector<PathStep> steps = parse_path_steps(ps);
        if (chain_is_ed25519(chain) && !path_all_hardened(steps)) {
            std::cerr << chain_name(chain)
                      << " SLIP-0010 Ed25519 paths must be fully hardened: " << ps << "\n";
            return false;
        }
        paths.push_back(steps);
    }

    // Gap limit: also try the last path element at indices 0..gap (address-index
    // sweep for when the index that holds funds is unknown). Not for xpub mode.
    if (opt.gap > 0 && !xpub_mode) {
        std::vector<std::vector<PathStep>> xp;
        std::vector<std::string> xs;
        for (size_t p = 0; p < paths.size(); ++p) {
            if (paths[p].empty()) { xp.push_back(paths[p]); xs.push_back(path_strs[p]); continue; }
            bool hard = paths[p].back().hardened;
            std::string base = path_strs[p];
            size_t sl = base.find_last_of('/');
            std::string prefix = (sl == std::string::npos) ? std::string() : base.substr(0, sl + 1);
            for (uint32_t gi = 0; gi <= opt.gap; ++gi) {
                std::vector<PathStep> steps = paths[p];
                steps.back().index = gi;
                xp.push_back(steps);
                xs.push_back(prefix + std::to_string(gi) + (hard ? "'" : ""));
            }
        }
        paths.swap(xp);
        path_strs.swap(xs);
    }

    if (target_required) {
        target.chain = chain;
        target.addr_type = addr_type;
        if (xpub_mode) {
            if (chain_is_ed25519(chain)) {
                std::cerr << "xpub matching is only for secp256k1 chains (not "
                          << chain_name(chain) << ")\n";
                return false;
            }
            target.is_xpub = true;
            if (!xpub_canonical(opt.xpub, target.canonical)) {
                std::cerr << "Invalid extended public key (--xpub): " << opt.xpub << "\n";
                return false;
            }
        } else if (!validate_and_normalize_target(chain, addr_type, opt.target, target.canonical)) {
            return false;
        }
    }
    return true;
}

static bool derived_matches(const DerivedResult &d, const TargetInfo &t) {
    return d.address == t.canonical;
}

#if BLOODHOUND_HAS_METAL
#endif

// Validate the GPU secp256k1 k*G implementation against OpenSSL over n random
// scalars (plus k=1,2). Returns true on an exact match for all.
// Precompute the windowed fixed-base table for the comb kernel: 64 four-bit
// windows x 16 digits; entry [i][d] = (d * 2^(4i)) * G as affine X||Y (32 BE
// bytes each). Digit 0 is the identity and left zero. 64 KiB total.
std::vector<unsigned char> build_comb_table() {
    std::vector<unsigned char> tbl((size_t)64 * 16 * 64, 0);
    EC_GROUP *grp = EC_GROUP_new_by_curve_name(NID_secp256k1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *s = BN_new(), *x = BN_new(), *y = BN_new();
    EC_POINT *P = EC_POINT_new(grp);
    for (int i = 0; i < 64; ++i) {
        for (int d = 1; d < 16; ++d) {
            BN_set_word(s, (BN_ULONG)d);
            BN_lshift(s, s, 4 * i);              // s = d * 2^(4i)
            EC_POINT_mul(grp, P, s, nullptr, nullptr, ctx); // s*G
            EC_POINT_get_affine_coordinates(grp, P, x, y, ctx);
            unsigned char *e = tbl.data() + (size_t)(i * 16 + d) * 64;
            BN_bn2binpad(x, e, 32);
            BN_bn2binpad(y, e + 32, 32);
        }
    }
    EC_POINT_free(P); BN_free(s); BN_free(x); BN_free(y);
    BN_CTX_free(ctx); EC_GROUP_free(grp);
    return tbl;
}

#if !BLOODHOUND_HAS_METAL
bool run_fe_selftest(const std::string &exe, int n) {
    (void)exe; (void)n;
    std::cerr << "fe-selftest requires a Metal build (macOS).\n";
    return false;
}
#endif


int main(int argc, char **argv) {
#if BLOODHOUND_HAS_METAL
    @autoreleasepool {
#else
    {
#endif
        // Pre-scan for --wordlist / --language so the wordlist can be loaded
        // before option parsing.
        std::string wlpath;
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--wordlist") {
                if (i + 1 < argc) wlpath = argv[++i];
            } else if (a.rfind("--wordlist=", 0) == 0) {
                wlpath = a.substr(11);
            } else if (a == "--language") {
                if (i + 1 < argc) wlpath = argv[++i];
            } else if (a.rfind("--language=", 0) == 0) {
                wlpath = a.substr(10);
            }
        }
        if (!load_wordlist(argv[0], wlpath)) return 1;

        Options opt;
        if (argc < 2) { usage(argv[0]); return 2; }
        {
            std::string first = argv[1];
            if (first == "-h" || first == "--help") { usage(argv[0]); return 0; }
        }
        opt.mode = argv[1];
        for (int i = 2; i < argc; ++i) {
            std::string a = argv[i];
            auto need = [&](const char *name) -> std::string {
                if (i + 1 >= argc) { std::cerr << "Missing value for " << name << "\n"; std::exit(2); }
                return argv[++i];
            };
            auto parse_val_u64 = [&](const char *name, const std::string &val) -> uint64_t {
                uint64_t v = 0;
                if (!parse_u64(val, v)) {
                    std::cerr << "Invalid " << name << ": " << val
                              << " (expected an unsigned 64-bit integer, max 18446744073709551615)\n";
                    std::exit(2);
                }
                return v;
            };
            auto need_u64 = [&](const char *name) -> uint64_t {
                return parse_val_u64(name, need(name));
            };
            if (a == "--target") opt.target = need("--target");
            else if (a == "--phrase") opt.phrase = need("--phrase");
            else if (a == "--interactive") opt.interactive = true;
            else if (a == "--ask-passphrase" || a == "--passphrase-prompt") opt.ask_passphrase = true;
            else if (a == "--passphrase") {
                if (i + 1 < argc) {
                    std::string next = argv[i + 1];
                    if (next.rfind("--", 0) != 0) opt.passphrase = argv[++i];
                    else opt.ask_passphrase = true;
                } else {
                    opt.ask_passphrase = true;
                }
            } else if (a.rfind("--passphrase=", 0) == 0) {
                opt.passphrase = a.substr(13);
            } else if (a == "--checkpoint") opt.checkpoint = need("--checkpoint");
            else if (a.rfind("--checkpoint=", 0) == 0) opt.checkpoint = a.substr(13);
            else if (a == "--words") {
                std::string val = need("--words");
                if (opt.mode == "gen" || opt.mode == "generate") {
                    uint64_t v = parse_val_u64("--words", val);
                    if (v != 12 && v != 24) {
                        std::cerr << "--words in generate mode must be 12 or 24\n";
                        return 2;
                    }
                    opt.word_count = (int)v;
                } else {
                    opt.phrase = val;
                }
            } else if (a == "--format") {
                std::string val = need("--format");
                if (val == "text") opt.format = OutputFormat::Text;
                else if (val == "json") opt.format = OutputFormat::Json;
                else if (val == "jsonl") opt.format = OutputFormat::Jsonl;
                else if (val == "csv") opt.format = OutputFormat::Csv;
                else {
                    std::cerr << "Invalid --format: " << val << " (expected text|json|jsonl|csv)\n";
                    return 2;
                }
            } else if (a.rfind("--format=", 0) == 0) {
                std::string val = a.substr(9);
                if (val == "text") opt.format = OutputFormat::Text;
                else if (val == "json") opt.format = OutputFormat::Json;
                else if (val == "jsonl") opt.format = OutputFormat::Jsonl;
                else if (val == "csv") opt.format = OutputFormat::Csv;
                else {
                    std::cerr << "Invalid --format: " << val << " (expected text|json|jsonl|csv)\n";
                    return 2;
                }
            } else if (a == "--output") opt.output = need("--output");
            else if (a.rfind("--output=", 0) == 0) opt.output = a.substr(9);
            else if (a == "--entropy") {
                std::string val = need("--entropy");
                if (val == "128") opt.entropy = 128;
                else if (val == "256") opt.entropy = 256;
                else {
                    std::cerr << "Invalid --entropy: " << val << " (expected 128 or 256)\n";
                    return 2;
                }
            } else if (a.rfind("--entropy=", 0) == 0) {
                std::string val = a.substr(10);
                if (val == "128") opt.entropy = 128;
                else if (val == "256") opt.entropy = 256;
                else {
                    std::cerr << "Invalid --entropy: " << val << " (expected 128 or 256)\n";
                    return 2;
                }
            } else if (a == "--seed") {
                opt.seed = need_u64("--seed");
                opt.have_seed = true;
            } else if (a.rfind("--seed=", 0) == 0) {
                opt.seed = parse_val_u64("--seed", a.substr(7));
                opt.have_seed = true;
            } else if (a == "--input") opt.input = need("--input");
            else if (a.rfind("--input=", 0) == 0) opt.input = a.substr(8);
            else if (a == "--language") {
                (void)need("--language");
            } else if (a.rfind("--language=", 0) == 0) {
                (void)a.substr(10);
            } else if (a == "--wordlist") opt.wordlist = need("--wordlist");
            else if (a.rfind("--wordlist=", 0) == 0) opt.wordlist = a.substr(11);
            else if (a == "--template") opt.tmpl = need("--template");
            else if (a == "--bag") opt.bag = need("--bag");
            else if (a == "--xpub") opt.xpub = need("--xpub");
            else if (a == "--gap") opt.gap = (uint32_t)need_u64("--gap");
            else if (a == "--chain") opt.chain = need("--chain");
            else if (a == "--address-type") opt.address_type = need("--address-type");
            else if (a == "--path") opt.paths.push_back(need("--path"));
            else if (a == "--start") opt.start = need_u64("--start");
            else if (a == "--count") { opt.have_count = true; opt.count = need_u64("--count"); }
            else if (a == "--limit") { opt.have_limit = true; opt.limit = need_u64("--limit"); }
            else if (a == "--seconds") { opt.seconds = atof(need("--seconds").c_str()); }
            else if (a == "--batch") opt.batch = need_u64("--batch");
            else if (a == "--capacity") opt.capacity = need_u64("--capacity");
            else if (a == "--threads") opt.grid_threads = (uint32_t)need_u64("--threads");
            else if (a == "--cpu-pbkdf2") opt.cpu_pbkdf2 = true;
            else if (a == "--backend") opt.backend = need("--backend");
            else if (a == "--info") opt.info = true;
            else if (a == "--forever" || a == "--infinite") opt.forever = true;
            else if (a == "--quiet") opt.quiet = true;
            else if (a == "-h" || a == "--help") { usage(argv[0]); return 0; }
            else { std::cerr << "Unknown arg: " << a << "\n"; usage(argv[0]); return 2; }
        }

        // Wipe secret-bearing option strings on every exit path from here on.
        ScopedSecureString guard_phrase(&opt.phrase);
        ScopedSecureString guard_pass(&opt.passphrase);
        ScopedSecureString guard_tmpl(&opt.tmpl);
        ScopedSecureString guard_bag(&opt.bag);

        if (opt.interactive && (opt.mode == "derive" || opt.mode == "check") && opt.phrase.empty()) {
            std::string secret;
            if (!read_secret_line("Mnemonic (12 or 24 words): ", secret)) {
                std::cerr << "Failed to read mnemonic\n";
                return 2;
            }
            opt.phrase = secret;
            secure_wipe_string(secret);
        }
        if (opt.ask_passphrase) {
            std::string secret;
            if (!read_secret_line("BIP-39 passphrase: ", secret)) {
                std::cerr << "Failed to read passphrase\n";
                return 2;
            }
            opt.passphrase = secret;
            secure_wipe_string(secret);
        }
        std::string passphrase_nfkd = to_nfkd(opt.passphrase);
        ScopedSecureString guard_pass_nfkd(&passphrase_nfkd);

        if (opt.info) {
            SolverConfig cfg;
            bool all_fixed = false;
            if (!parse_template_config(opt, cfg, all_fixed)) return 2;
            std::cout << cfg.total << "\n";
            return 0;
        }

        if (opt.mode == "secp-selftest") {
            int n = (opt.count > 0) ? (int)std::min<uint64_t>(opt.count, 1u << 20) : 4096;
            return run_backend_secp_selftest(argv[0], opt.backend, n) ? 0 : 1;
        }
        if (opt.mode == "fe-selftest") {
            int n = (opt.count > 0) ? (int)std::min<uint64_t>(opt.count, 1u << 20) : 4096;
            return run_fe_selftest(argv[0], n) ? 0 : 1;
        }
        if (opt.mode == "derive" || opt.mode == "check") {
            if (opt.phrase.empty() && !opt.input.empty()) {
                std::ifstream in(opt.input == "-" ? "/dev/stdin" : opt.input);
                std::string line;
                if (!std::getline(in, line)) {
                    std::cerr << "Failed to read phrase from input\n";
                    return 2;
                }
                opt.phrase = line;
            }
            if (opt.phrase.empty()) { std::cerr << "--phrase required\n"; return 2; }
            std::vector<int> idx;
            std::string bad_word;
            if (!phrase_to_indices(opt.phrase, idx, bad_word)) {
                std::cerr << "Invalid BIP-39 word: " << bad_word << "\n";
                return 1;
            }
            int nwords = (int)idx.size();
            if (nwords != 12 && nwords != 24) {
                std::cerr << "Need 12 or 24 words, got " << idx.size() << "\n";
                return 1;
            }
            // Canonical mnemonic sentence for seed derivation: NFKD words
            // joined by single ASCII spaces, so extra whitespace or U+3000 in
            // user input cannot change the derived wallet.
            std::string canonical_phrase;
            for (int i = 0; i < nwords; ++i) {
                if (i) canonical_phrase.push_back(' ');
                canonical_phrase += g_words[(size_t)idx[i]];
            }
            ScopedSecureString canonical_phrase_guard(&canonical_phrase);
            int cs_bits = (nwords == 12) ? 4 : 8;
            int ent_len = (nwords == 12) ? 16 : 32;
            uint32_t words[8];
            uint32_t expected_cs = 0;
            build_entropy(idx.data(), nwords, words, expected_cs);
            unsigned char entropy[32];
            memset(entropy, 0, sizeof(entropy));
            for (int i = 0; i < ent_len / 4; ++i) {
                entropy[4 * i] = (unsigned char)(words[i] >> 24);
                entropy[4 * i + 1] = (unsigned char)(words[i] >> 16);
                entropy[4 * i + 2] = (unsigned char)(words[i] >> 8);
                entropy[4 * i + 3] = (unsigned char)(words[i]);
            }
            unsigned char digest[SHA256_DIGEST_LENGTH];
            SHA256(entropy, (size_t)ent_len, digest);
            unsigned int got_cs = (unsigned int)digest[0] >> (8 - cs_bits);
            std::cout << "words: " << nwords
                      << " checksum: " << (got_cs == expected_cs ? "VALID" : "INVALID")
                      << " (got 0x" << std::hex << got_cs
                      << ", expected 0x" << expected_cs << std::dec << ")\n";
            if (opt.mode == "derive") {
                ChainKind chain;
                AddrType addr_type;
                TargetInfo dummy_target;
                std::vector<std::vector<PathStep>> paths;
                std::vector<std::string> path_strs;
                if (!resolve_chain_config(opt, false, chain, addr_type, dummy_target,
                                          paths, path_strs)) {
                    return 2;
                }
                unsigned char seed[64];
                if (!bip39_mnemonic_to_seed(canonical_phrase, passphrase_nfkd, seed)) {
                    std::cerr << "derive failed\n";
                    return 1;
                }
                ScopedSecretBytes seed_guard(seed, sizeof(seed));
                std::cout << "chain:  " << chain_name(chain);
                if (chain == CHAIN_BITCOIN || chain == CHAIN_LITECOIN ||
                    chain == CHAIN_BITCOIN_CASH) {
                    std::cout << " (" << addr_type_name(addr_type) << ")";
                }
                std::cout << "\n";
                for (size_t k = 0; k < paths.size(); ++k) {
                    DerivedResult d;
                    if (!derive_chain(seed, chain, addr_type, paths[k], path_strs[k], d)) {
                        std::cerr << "derive failed\n";
                        return 1;
                    }
                    std::cout << "path:   " << d.path << "\n";
                    std::cout << "address: " << d.address << "\n";
                    std::cout << "pubhex: " << hex32(d.pub, d.pub_len) << "\n";
                    if (chain_is_ed25519(chain)) {
                        if (chain == CHAIN_SOLANA) {
                            std::cout << "privkey(base58): " << base58_encode(d.priv, 32) << "\n";
                        } else if (chain == CHAIN_STELLAR) {
                            std::cout << "privkey(StrKey): " << stellar_secret(d.priv) << "\n";
                        }
                    } else {
                        int wif = chain_wif_version(chain);
                        if (wif >= 0) {
                            unsigned char payload[34];
                            payload[0] = (unsigned char)wif;
                            memcpy(payload + 1, d.priv, 32);
                            payload[33] = 0x01;
                            std::cout << "privkey(WIF): "
                                      << base58check_encode(payload, sizeof(payload)) << "\n";
                        }
                    }
                    std::cout << "privhex: " << hex32(d.priv, 32) << "\n";
                }
                // For secp256k1 chains, also print the BIP44 account extended
                // public key (xpub), which can be fed back to `target --xpub`.
                if (!chain_is_ed25519(chain)) {
                    int coin = chain_slip44(chain);
                    std::string acct = "m/44'/" + std::to_string(coin) + "'/0'";
                    std::vector<PathStep> apath = parse_path_steps(acct);
                    std::string xpub;
                    if (serialize_xpub(seed, apath, xpub)) {
                        std::cout << "account-xpub (" << acct << "): " << xpub << "\n";
                    }
                }
                if (!opt.quiet)
                    std::cerr << "warning: output contains private keys and recovery material\n";
            }
            return 0;
        }

        // Generate checksum-valid BIP-39 phrases by brute-forcing entropy
        // counters. The entropy is all zero bytes except the final 8 bytes,
        // which hold the big-endian counter.
        if (opt.backend != "auto" && opt.backend != "cpu" && opt.backend != "metal" &&
            opt.backend != "vulkan" && opt.backend != "cuda" && opt.backend != "opencl") {
            std::cerr << "Unknown --backend: " << opt.backend << " (expected auto|cpu|metal|vulkan|cuda|opencl)\n";
            return 2;
        }
        auto requested_backend = bloodhound::parse_backend(opt.backend);
        if (requested_backend != bloodhound::BackendKind::Auto &&
            !bloodhound::backend_available(requested_backend)) {
            std::cerr << "Backend '" << opt.backend << "' is not available in this build.\n";
            return 2;
        }
        auto active_caps = bloodhound::select_backend(requested_backend);
        std::string effective_backend = active_caps.name;
        if (effective_backend == "cpu") opt.cpu_pbkdf2 = true;
        if (!opt.quiet && (opt.mode == "target" || opt.mode == "scan")) {
            std::cerr << "backend=" << effective_backend
                      << " caps[checksum_scan=" << (active_caps.checksum_scan ? "1" : "0")
                      << " pbkdf2=" << (active_caps.pbkdf2 ? "1" : "0")
                      << " secp256k1=" << (active_caps.secp256k1 ? "1" : "0") << "]\n";
        }

        if (opt.mode == "gen" || opt.mode == "generate") {
            int nwords = opt.word_count;
            if (opt.entropy == 128) nwords = 12;
            else if (opt.entropy == 256) nwords = 24;
            if (nwords == 0) nwords = 12; // default: 12 words (128 bits)
            if (nwords != 12 && nwords != 24) {
                std::cerr << "generate needs --words 12 or 24 or --entropy 128|256\n";
                return 2;
            }
            int ent_len = (nwords == 12) ? 16 : 32;
            uint64_t count = opt.have_count ? opt.count : (opt.have_limit ? opt.limit : 10);
            uint64_t limit = opt.have_limit ? opt.limit : count;
            if (opt.forever) {
                count = UINT64_MAX;
                limit = UINT64_MAX;
            }
            uint64_t start = opt.have_seed ? opt.seed : opt.start;
            // Keep start + done-1 within uint64_t unless wrapping forever.
            if (!opt.forever) {
                uint64_t max_count = (start == 0) ? UINT64_MAX : (UINT64_MAX - start + 1);
                if (count > max_count) count = max_count;
            }
            OutputTarget target(opt.output);
            std::vector<std::string> json_phrases;
            auto t0 = std::chrono::steady_clock::now();
            uint64_t printed = 0;
            double last_report = 0.0;
            for (uint64_t done = 0; opt.forever || (done < count && printed < limit); ++done) {
                double elapsed = 0.0;
                if (opt.seconds > 0 || opt.forever) {
                    elapsed = std::chrono::duration<double>(
                        std::chrono::steady_clock::now() - t0).count();
                }
                if (opt.seconds > 0 && elapsed >= opt.seconds) break;
                uint64_t ctr = start + done;
                unsigned char entropy[32];
                memset(entropy, 0, sizeof(entropy));
                for (int i = 0; i < 8; ++i) {
                    entropy[ent_len - 8 + i] = (unsigned char)(ctr >> (56 - 8 * i));
                }
                unsigned char digest[SHA256_DIGEST_LENGTH];
                SHA256(entropy, (size_t)ent_len, digest);
                std::string phrase;
                ScopedSecureString phrase_guard(&phrase);
                for (int w = 0; w < nwords; ++w) {
                    uint32_t v = 0;
                    for (int b = 0; b < 11; ++b) {
                        int p = w * 11 + b;
                        uint32_t bit;
                        if (p < ent_len * 8) {
                            bit = (uint32_t)(entropy[p >> 3] >> (7 - (p & 7))) & 1u;
                        } else {
                            int k = p - ent_len * 8; // checksum bit index (0 = MSB)
                            bit = (uint32_t)(digest[0] >> (7 - k)) & 1u;
                        }
                        v = (v << 1) | bit;
                    }
                    if (w) phrase.push_back(' ');
                    phrase += g_words[(size_t)v];
                }
                switch (opt.format) {
                    case OutputFormat::Text:
                        write_phrase_text(*target.out, phrase);
                        break;
                    case OutputFormat::Jsonl:
                        write_phrase_jsonl(*target.out, phrase);
                        break;
                    case OutputFormat::Csv:
                        write_phrase_csv(*target.out, phrase);
                        break;
                    case OutputFormat::Json:
                        json_phrases.push_back(phrase);
                        break;
                }
                if (!target.out) {
                    std::cerr << "generate: write error on output target (closed pipe or disk full)\n";
                    return 1;
                }
                ++printed;
                if (opt.forever && !opt.quiet && elapsed - last_report >= 5.0) {
                    last_report = elapsed;
                    std::cerr << "generated=" << printed << " elapsed=" << elapsed
                              << "s rate=" << (elapsed > 0 ? printed / elapsed : 0.0)
                              << " phrases/s last_ctr=" << ctr << "\n";
                    std::cout.flush();
                }
            }
            if (opt.format == OutputFormat::Json) {
                write_phrases_json(*target.out, json_phrases);
            }
            if (!opt.quiet) {
                double elapsed = std::chrono::duration<double>(
                    std::chrono::steady_clock::now() - t0).count();
                std::cerr << "generated=" << printed << " elapsed=" << elapsed
                          << "s rate=" << (elapsed > 0 ? printed / elapsed : 0.0)
                          << " phrases/s\n";
            }
            return 0;
        }

        // Anagram: the words are known but the order is not. A --bag of words is
        // permuted over the blank positions (a --template may pin known
        // positions); each arrangement is checksum-filtered, then the valid ones
        // are derived and matched against the target. Order matters in BIP-39, so
        // this recovers a shuffled backup.
        if (opt.mode == "anagram") {
            ChainKind chain; AddrType addr_type; TargetInfo target;
            std::vector<std::vector<PathStep>> paths; std::vector<std::string> path_strs;
            if (!resolve_chain_config(opt, true, chain, addr_type, target, paths, path_strs))
                return 2;

            if (opt.bag.empty()) { std::cerr << "anagram needs --bag \"<words>\"\n"; return 2; }
            std::vector<int> pool;
            {
                std::string bag_norm = to_nfkd(opt.bag);
                std::istringstream iss(bag_norm); std::string w;
                while (iss >> w) {
                    auto it = g_index.find(w);
                    if (it == g_index.end()) {
                        std::cerr << "Invalid BIP-39 word in --bag: " << w << "\n";
                        secure_wipe_string(bag_norm);
                        return 1;
                    }
                    pool.push_back(it->second);
                }
                secure_wipe_string(bag_norm);
            }

            int base_idx[24]; for (int &x : base_idx) x = -1;
            std::vector<int> blank_pos;
            int nwords;
            if (!opt.tmpl.empty()) {
                std::string tmpl_norm = to_nfkd(opt.tmpl);
                std::istringstream iss(tmpl_norm); std::vector<std::string> toks; std::string t;
                ScopedSecureStrings toks_guard(&toks);
                while (iss >> t) toks.push_back(t);
                secure_wipe_string(t);
                secure_wipe_string(tmpl_norm);
                if (toks.size() != 12 && toks.size() != 24) {
                    std::cerr << "--template needs 12 or 24 tokens, got " << toks.size() << "\n"; return 2;
                }
                nwords = (int)toks.size();
                for (int i = 0; i < nwords; ++i) {
                    if (toks[i] == "?" || toks[i] == "_" || toks[i] == "*") blank_pos.push_back(i);
                    else {
                        auto it = g_index.find(toks[i]);
                        if (it == g_index.end()) { std::cerr << "--template position " << (i + 1)
                            << ": not a BIP-39 word: " << toks[i] << "\n";
                            return 2; }
                        base_idx[i] = it->second;
                    }
                }
            } else {
                if (pool.size() != 12 && pool.size() != 24) {
                    std::cerr << "anagram without --template needs a 12- or 24-word --bag\n"; return 2;
                }
                nwords = (int)pool.size();
                for (int i = 0; i < nwords; ++i) blank_pos.push_back(i);
            }
            int K = (int)blank_pos.size();
            if (K == 0) { std::cerr << "no blanks to permute\n"; return 2; }
            if ((int)pool.size() != K) {
                std::cerr << "--bag has " << pool.size() << " words but there are "
                          << K << " blank position(s) to fill\n"; return 2;
            }
            if (!opt.quiet && K >= 13)
                std::cerr << "note: " << K << " floating words means up to " << K
                          << "! arrangements; this can take a long time.\n";

            std::sort(pool.begin(), pool.end());
            std::vector<int> firsts;
            for (size_t i = 0; i < pool.size(); ++i)
                if (i == 0 || pool[i] != pool[i - 1]) firsts.push_back(pool[i]);

            std::atomic<bool> stop{false};
            std::atomic<uint64_t> progress{0};
            std::atomic<size_t> fi{0};
            std::mutex res_mtx;
            std::string found_phrase, found_path; DerivedResult found_result; bool found = false;
            ScopedSecureString found_phrase_guard(&found_phrase);
            auto t0 = std::chrono::steady_clock::now();

            auto worker = [&]() {
                set_worker_thread_qos();
                int idx[24];
                unsigned char seed[64];
                ScopedSecretBytes seed_guard(seed, sizeof(seed));
                uint64_t local = 0;
                while (!stop.load(std::memory_order_relaxed)) {
                    size_t u = fi.fetch_add(1, std::memory_order_relaxed);
                    if (u >= firsts.size()) break;
                    int fv = firsts[u];
                    std::vector<int> rem; rem.reserve(pool.size() - 1);
                    bool removed = false;
                    for (int x : pool) { if (!removed && x == fv) { removed = true; continue; } rem.push_back(x); }
                    do {
                        if ((++local & 0xffff) == 0) {
                            if (stop.load(std::memory_order_relaxed)) break;
                            if (opt.seconds > 0 &&
                                std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count() >= opt.seconds) {
                                stop.store(true); break;
                            }
                            progress.fetch_add(0x10000, std::memory_order_relaxed);
                        }
                        memcpy(idx, base_idx, sizeof(idx));
                        idx[blank_pos[0]] = fv;
                        for (int j = 1; j < K; ++j) idx[blank_pos[j]] = rem[j - 1];
                        if (checksum_valid_idx(idx, nwords)) {
                            std::string phrase;
                            for (int i = 0; i < nwords; ++i) { if (i) phrase.push_back(' '); phrase += g_words[idx[i]]; }
                            if (bip39_mnemonic_to_seed(phrase, passphrase_nfkd, seed)) {
                                for (size_t k = 0; k < paths.size(); ++k) {
                                    DerivedResult d;
                                    if (!derive_chain(seed, chain, addr_type, paths[k], path_strs[k], d, target.is_xpub)) continue;
                                    if (derived_matches(d, target)) {
                                        std::lock_guard<std::mutex> lk(res_mtx);
                                        if (!stop.exchange(true)) {
                                            found_phrase = phrase; found_path = d.path; found_result = d; found = true;
                                        }
                                        break;
                                    }
                                }
                            }
                            secure_wipe_string(phrase);
                        }
                    } while (std::next_permutation(rem.begin(), rem.end()) &&
                             !stop.load(std::memory_order_relaxed));
                }
            };

            unsigned int hw = std::thread::hardware_concurrency();
            if (hw == 0) hw = 8;
            unsigned int nthr = std::min<unsigned int>(hw, std::max<unsigned int>(1, (unsigned int)firsts.size()));
            std::vector<std::thread> th;
            for (unsigned int i = 0; i < nthr; ++i) th.emplace_back(worker);
            for (auto &t : th) t.join();

            if (found) { print_found(found_phrase, chain, addr_type, found_path, found_result, opt.quiet); return 0; }
            double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            std::cerr << "No matching arrangement found. elapsed=" << elapsed << "s\n";
            return 1;
        }

        if (opt.mode != "scan" && opt.mode != "target") {
            std::cerr << "Unknown mode: " << opt.mode << "\n"; usage(argv[0]); return 2;
        }

        SolverConfig cfg;
        bool all_fixed = false;
        if (!parse_template_config(opt, cfg, all_fixed)) return 2;

        // Resolve target chain, address validation, and derivation paths.
        ChainKind chain = CHAIN_SOLANA;
        AddrType addr_type = ADDR_DEFAULT;
        TargetInfo target;
        std::vector<std::vector<PathStep>> paths;
        std::vector<std::string> path_strs;
        bool have_target = false;
        if (opt.mode == "target") {
            if (opt.target.empty() && opt.xpub.empty()) {
                std::cerr << "target mode needs --target <ADDRESS> or --xpub <EXTENDED_KEY>\n";
                return 2;
            }
            if (!opt.target.empty() && !opt.xpub.empty()) {
                std::cerr << "use either --target or --xpub, not both\n";
                return 2;
            }
            if (!resolve_chain_config(opt, true, chain, addr_type, target, paths, path_strs)) {
                return 2;
            }
            have_target = true;
        } else {
            opt.limit = opt.have_limit ? opt.limit : 10;
            if (!opt.have_limit && opt.limit == 0) opt.limit = 10;
        }

        // All blank words fixed: just check one phrase.
        if (all_fixed || cfg.nvar == 0) {
            std::string phrase;
            ScopedSecureString phrase_guard(&phrase);
            phrase_into(0, cfg, phrase);
            unsigned char digest[SHA256_DIGEST_LENGTH];
            unsigned char entropy[32];
            memset(entropy, 0, sizeof(entropy));
            int ent_len = (cfg.nwords == 12) ? 16 : 32;
            for (int i = 0; i < ent_len / 4; ++i) {
                entropy[4 * i] = (unsigned char)(cfg.base_words[i] >> 24);
                entropy[4 * i + 1] = (unsigned char)(cfg.base_words[i] >> 16);
                entropy[4 * i + 2] = (unsigned char)(cfg.base_words[i] >> 8);
                entropy[4 * i + 3] = (unsigned char)(cfg.base_words[i]);
            }
            SHA256(entropy, (size_t)ent_len, digest);
            unsigned int got_cs = (unsigned int)digest[0] >> (8 - cfg.cs_bits);
            if (got_cs != cfg.checksum) {
                std::cerr << "Phrase checksum INVALID (got 0x" << std::hex << got_cs
                          << ", need 0x" << (unsigned int)cfg.checksum << std::dec << ")\n";
                return 1;
            }
            std::cout << "Phrase checksum VALID\n" << phrase << "\n";
            if (have_target) {
                unsigned char seed[64];
                if (!bip39_mnemonic_to_seed(phrase, passphrase_nfkd, seed)) {
                    std::cerr << "derive failed\n";
                    return 1;
                }
                ScopedSecretBytes seed_guard(seed, sizeof(seed));
                bool found = false;
                for (size_t k = 0; k < paths.size(); ++k) {
                    DerivedResult d;
                    if (!derive_chain(seed, chain, addr_type, paths[k], path_strs[k], d, target.is_xpub)) {
                        std::cerr << "derive failed\n";
                        return 1;
                    }
                    std::cout << "path:   " << d.path << "\naddress: " << d.address << "\n";
                    if (derived_matches(d, target)) {
                        print_found(phrase, chain, addr_type, d.path, d, opt.quiet);
                        found = true;
                    }
                }
                return found ? 0 : 1;
            }
            return 0;
        }

        uint64_t total_space = cfg.total;
        if (opt.start >= total_space) { std::cerr << "--start is beyond search space\n"; return 2; }
        uint64_t max_count = total_space - opt.start;
        uint64_t count = opt.have_count ? std::min(opt.count, max_count) : max_count;
        if (count == 0) { std::cerr << "Nothing to scan\n"; return 2; }

        // --- Checkpoint setup / resume validation -------------------------
        // The checkpoint stores only public metadata plus a SHA-256 hash of
        // the canonical search configuration (which includes the template,
        // passphrase and target). None of those secrets are written to disk.
        CheckpointState cp_state;
        std::string cp_hash;
        bool cp_enabled = !opt.checkpoint.empty();
        uint64_t cp_done_base = 0;
        uint64_t scan_start = opt.start;
        uint64_t scan_count = count;
        if (cp_enabled) {
            std::string canon;
            auto add_field = [&](const char *k, const std::string &v) {
                canon += k;
                canon.push_back('=');
                canon += std::to_string(v.size());
                canon.push_back(':');
                canon += v;
                canon.push_back('\n');
            };
            std::string tmpl_norm = to_nfkd(opt.tmpl);
            add_field("mode", opt.mode);
            add_field("template", tmpl_norm);
            secure_wipe_string(tmpl_norm);
            add_field("chain", chain_name(chain));
            add_field("address_type", addr_type_name(addr_type));
            std::string paths_join;
            for (size_t i = 0; i < path_strs.size(); ++i) {
                if (i) paths_join.push_back(',');
                paths_join += path_strs[i];
            }
            add_field("paths", paths_join);
            add_field("target", target.canonical);
            add_field("xpub", target.is_xpub ? "1" : "0");
            add_field("passphrase", passphrase_nfkd);
            add_field("start", std::to_string(opt.start));
            add_field("count", std::to_string(count));
            add_field("total", std::to_string(cfg.total));
            add_field("nwords", std::to_string(cfg.nwords));
            add_field("cs_bits", std::to_string(cfg.cs_bits));
            cp_hash = checkpoint_config_hash(canon);
            secure_wipe_string(canon);

            if (checkpoint_exists(opt.checkpoint)) {
                std::string err;
                if (!checkpoint_load(opt.checkpoint, cp_state, err)) {
                    std::cerr << "Checkpoint error: " << err << "\n";
                    return 2;
                }
                if (cp_state.config_hash != cp_hash) {
                    std::cerr << "Checkpoint configuration mismatch for " << opt.checkpoint
                              << " (template, passphrase, target, paths, chain, or range changed)\n";
                    return 2;
                }
                if (cp_state.mode != opt.mode ||
                    cp_state.chain != chain_name(chain) ||
                    cp_state.address_type != addr_type_name(addr_type) ||
                    cp_state.paths != paths_join ||
                    cp_state.start != opt.start || cp_state.count != count ||
                    cp_state.nwords != (uint64_t)cfg.nwords ||
                    cp_state.cs_bits != (uint64_t)cfg.cs_bits ||
                    cp_state.total != cfg.total) {
                    std::cerr << "Checkpoint metadata is inconsistent with the requested search\n";
                    return 2;
                }
                cp_done_base = cp_state.done;
                scan_start = cp_state.next_counter;
                scan_count = count - cp_state.done;
                if (!opt.quiet) {
                    std::cerr << "resuming checkpoint: done=" << cp_state.done
                              << " next_counter=" << scan_start
                              << " remaining=" << scan_count << "\n";
                }
                if (scan_count == 0) {
                    std::cerr << "Checkpoint search already complete\n";
                    return opt.mode == "target" ? 1 : 0;
                }
            } else {
                cp_state.version = 1;
                cp_state.mode = opt.mode;
                cp_state.chain = chain_name(chain);
                cp_state.address_type = addr_type_name(addr_type);
                cp_state.paths = paths_join;
                cp_state.config_hash = cp_hash;
                cp_state.nwords = (uint64_t)cfg.nwords;
                cp_state.cs_bits = (uint64_t)cfg.cs_bits;
                cp_state.total = cfg.total;
                cp_state.start = opt.start;
                cp_state.count = count;
                cp_state.done = 0;
                cp_state.next_counter = opt.start;
                cp_state.checksum_matches = 0;
                cp_state.matches_written = 0;
                std::string err;
                if (!checkpoint_save(opt.checkpoint, cp_state, err)) {
                    std::cerr << "Checkpoint error: " << err << "\n";
                    return 2;
                }
            }
        }
        auto cp_flush = [&](uint64_t progress_done, uint64_t cs_total,
                            uint64_t printed_total) -> bool {
            if (!cp_enabled) return true;
            cp_state.done = cp_done_base + progress_done;
            cp_state.next_counter = opt.start + cp_state.done;
            cp_state.checksum_matches = cs_total;
            cp_state.matches_written = printed_total;
            std::string err;
            if (!checkpoint_save(opt.checkpoint, cp_state, err)) {
                std::cerr << "Checkpoint write error: " << err << "\n";
                return false;
            }
            return true;
        };
        auto cp_complete = [&]() {
            if (!cp_enabled) return;
            std::remove(opt.checkpoint.c_str());
            std::remove((opt.checkpoint + ".tmp").c_str());
        };

        // GPU-accelerated secp256k1 derivation path. CPU filters candidates by
        // checksum, runs BIP32 CKD and (optionally shared) PBKDF2; the active
        // compute backend batches all EC scalar multiplies (comb kernel) and,
        // when advertised by caps().pbkdf2, a share of the PBKDF2 work. Enabled
        // for any backend with secp256k1 acceleration; --cpu-pbkdf2 forces the
        // pure-CPU fallback and ed25519 / --xpub use the unified path below.
        bool secp_gpu_path = active_caps.secp256k1
                             && !opt.cpu_pbkdf2 && opt.mode == "target"
                             && !target.is_xpub && !chain_is_ed25519(chain);
        if (secp_gpu_path) {
            auto backend = bloodhound::create_backend(bloodhound::parse_backend(effective_backend));
            if (!backend) {
                std::cerr << "Failed to create backend '" << effective_backend << "'\n";
                return 1;
            }
            if (!backend->init_scan(argv[0], opt.grid_threads, opt.tg_size, 256, {})) {
                std::cerr << "Failed to initialize backend '" << effective_backend << "'\n";
                return 1;
            }
            // Cheap preflight so a missing/broken GPU kernel (e.g. shader not
            // compiled, driver quirk) falls back to the CPU path instead of
            // aborting the search.
            unsigned char probe_priv[32] = {0};
            probe_priv[31] = 1;
            unsigned char probe_jac[96], probe_x[32], probe_y[32];
            unsigned char probe_pub[65];
            size_t probe_len = 0;
            bool probe_ok = backend->secp_scalarmult(probe_priv, 1, probe_jac)
                            && jac_to_affine(probe_jac, probe_x, probe_y)
                            && secp_pubkey(probe_priv, probe_pub, sizeof(probe_pub),
                                           probe_len, false)
                            && probe_len == 65
                            && memcmp(probe_x, probe_pub + 1, 32) == 0
                            && memcmp(probe_y, probe_pub + 33, 32) == 0;
            std::string dev_name;
            if (!probe_ok) {
                std::cerr << "warning: backend '" << effective_backend
                          << "' failed secp256k1 GPU preflight; falling back to CPU derivation\n";
                secp_gpu_path = false;
            } else {
                dev_name = backend->device_name();
                unsigned hw = std::thread::hardware_concurrency(); if (!hw) hw = 8;
                const size_t CHUNK = 16384;
                // Fraction of each window's PBKDF2 sent to the backend; the CPU
                // cores derive the rest concurrently.
                double GPU_FRAC = 0.5;
                if (const char *e = getenv("BH_GPU_FRAC")) { double v = atof(e); if (v > 0 && v < 1) GPU_FRAC = v; }
                int nwords = cfg.nwords;
                std::vector<unsigned char> seeds; seeds.reserve(CHUNK * 64);
                std::vector<uint64_t> ctrs; ctrs.reserve(CHUNK);
                bool found = false;
                std::string found_phrase; ScopedSecureString found_phrase_guard(&found_phrase);
                DerivedResult found_d; size_t found_path = 0;
                auto t_begin = std::chrono::steady_clock::now();
                uint64_t cs_matches = cp_enabled ? cp_state.checksum_matches : 0;
                bool gpu_fail = false;
                bool pbkdf2_offload = backend->caps().pbkdf2 && !opt.cpu_pbkdf2;
                auto wipe_seeds = [&]() {
                    if (!seeds.empty()) secure_wipe(seeds.data(), seeds.size());
                    seeds.clear();
                    ctrs.clear();
                };
                auto flush = [&]() {
                    size_t cnt = ctrs.size();
                    if (!cnt || found) { wipe_seeds(); return; }
                    for (size_t p = 0; p < paths.size() && !found; ++p) {
                        std::vector<std::string> addr;
                        if (!gpu_secp_addresses(*backend, seeds.data(), cnt, paths[p], chain, addr_type, hw, addr)) {
                            gpu_fail = true; wipe_seeds(); return;
                        }
                        for (size_t i = 0; i < cnt; ++i) {
                            if (!addr[i].empty() && addr[i] == target.canonical) {
                                unsigned char sd[64]; memcpy(sd, seeds.data() + i * 64, 64);
                                ScopedSecretBytes sd_guard(sd, sizeof(sd));
                                DerivedResult d;
                                derive_chain(sd, chain, addr_type, paths[p], path_strs[p], d);
                                found = true; found_d = d; found_path = p;
                                phrase_into(ctrs[i], cfg, found_phrase);
                                break;
                            }
                        }
                    }
                    wipe_seeds();
                };
                if (!opt.quiet) {
                    std::cerr << "mode=target(gpu-secp) chain=" << chain_name(chain)
                              << " unknowns=" << cfg.nvar << " search_space=" << scan_count
                              << " device=" << dev_name << "\n";
                }
                // Each window of counters yields ~CHUNK checksum-valid phrases.
                uint64_t cs_denom = 1ull << cfg.cs_bits;
                uint64_t window = CHUNK * cs_denom;
                for (uint64_t base = 0; base < scan_count && !found && !gpu_fail; base += window) {
                    uint64_t wcount = std::min<uint64_t>(window, scan_count - base);
                    // 1. Parallel checksum filter: collect valid (ctr, phrase) in
                    //    counter order (PBKDF2 deferred so GPU + CPU can share it).
                    std::vector<std::vector<uint64_t>> tctr(hw);
                    std::vector<std::vector<std::string>> tph(hw);
                    std::vector<std::thread> gens;
                    size_t per = (size_t)((wcount + hw - 1) / hw);
                    for (unsigned t = 0; t < hw; ++t) {
                        size_t a = (size_t)t * per, bnd = std::min<size_t>((size_t)wcount, a + per);
                        if (a >= bnd) break;
                        gens.emplace_back([&, t, a, bnd]() {
                            int idx[24];
                            for (size_t j = a; j < bnd; ++j) {
                                uint64_t ctr = scan_start + base + j;
                                fill_idx(ctr, cfg, idx);
                                if (!checksum_valid_idx(idx, nwords)) continue;
                                std::string ph; ph.reserve(200);
                                for (int i = 0; i < nwords; ++i) { if (i) ph.push_back(' '); ph += g_words[idx[i]]; }
                                tctr[t].push_back(ctr);
                                tph[t].push_back(std::move(ph));
                            }
                        });
                    }
                    for (auto &g : gens) g.join();
                    ctrs.clear();
                    std::vector<std::string> vph;
                    for (unsigned t = 0; t < hw; ++t)
                        for (size_t i = 0; i < tctr[t].size(); ++i) {
                            ctrs.push_back(tctr[t][i]);
                            vph.push_back(std::move(tph[t][i]));
                        }
                    size_t cnt = ctrs.size();
                    cs_matches += cnt;
                    if (cnt) {
                        // 2. Split PBKDF2: backend derives [0,gshare) while CPU
                        //    cores derive [gshare,cnt) in parallel.
                        seeds.assign(cnt * 64, 0);
                        size_t gshare = pbkdf2_offload ? (size_t)(cnt * GPU_FRAC) : 0;
                        bool gpu_pbk_ok = true;
                        std::thread gpu_pbk_thread;
                        if (gshare > 0) {
                            gpu_pbk_thread = std::thread([&]() {
                                if (!backend->pbkdf2_batch(vph, 0, gshare, passphrase_nfkd, seeds.data()))
                                    gpu_pbk_ok = false;
                            });
                        }
                        parallel_for(cnt - gshare, hw, [&](size_t a, size_t b) {
                            unsigned char sd[64];
                            ScopedSecretBytes sd_guard(sd, sizeof(sd));
                            for (size_t i = gshare + a; i < gshare + b; ++i)
                                if (bip39_mnemonic_to_seed(vph[i], passphrase_nfkd, sd))
                                    memcpy(&seeds[i * 64], sd, 64);
                        });
                        if (gpu_pbk_thread.joinable()) gpu_pbk_thread.join();
                        if (!gpu_pbk_ok) {
                            // Backend PBKDF2 failed (or passphrase too long for GPU);
                            // derive that share on the CPU.
                            parallel_for(gshare, hw, [&](size_t a, size_t b) {
                                unsigned char sd[64];
                                ScopedSecretBytes sd_guard(sd, sizeof(sd));
                                for (size_t i = a; i < b; ++i)
                                    if (bip39_mnemonic_to_seed(vph[i], passphrase_nfkd, sd))
                                        memcpy(&seeds[i * 64], sd, 64);
                            });
                            pbkdf2_offload = false;
                        }
                        // 3. GPU EC + parallel CKD/affine + compare.
                        flush();
                    }
                    for (auto &s : vph) secure_wipe_string(s);
                    vph.clear();
                    for (auto &row : tph)
                        for (auto &s : row) secure_wipe_string(s);
                    tph.clear();
                    if (!gpu_fail && !found) {
                        if (!cp_flush(base + wcount, cs_matches, 0)) return 1;
                    }
                    if (opt.seconds > 0) {
                        double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
                        if (el >= opt.seconds) break;
                    }
                }
                wipe_seeds();
                if (gpu_fail) { std::cerr << "GPU secp derivation failed\n"; return 1; }
                if (found) {
                    cp_complete();
                    print_found(found_phrase, chain, addr_type, found_d.path, found_d, opt.quiet);
                    return 0;
                }
                double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
                std::cerr << "No match in scanned range. scanned=" << scan_count
                          << " checksum_matches=" << cs_matches << " elapsed=" << el << "s\n";
                return 1;
            }
        }

        // Defaults. Keep dispatches short enough for macOS GPU watchdog and
        // buffer expected matches comfortably.
        bool stop_at_limit = (opt.mode == "scan") && (opt.have_limit || true);
        uint64_t limit = opt.limit;
        if (opt.mode == "target") { stop_at_limit = false; limit = 0; }
        uint64_t batch = opt.batch;
        if (batch == 0) {
            if (opt.mode == "target") {
                batch = 1ull << 22; // ~16k checksum-valid phrases per batch to derive
            } else {
                // With --limit 10, a 65536 batch has ~256 checksum matches;
                // P(no match) is ~e^-256. For large/unlimited scans use ~1B.
                batch = (opt.have_limit || !opt.have_count) ? 65536ull : (1ull << 28);
                if (limit > 16 && opt.have_limit) {
                    uint64_t want = limit * 512ull;
                    if (want > batch) batch = std::min<uint64_t>(1ull << 28, (want + 65535ull) & ~65535ull);
                }
            }
        }
        batch = std::max<uint64_t>(1, batch);
        uint64_t capacity = opt.capacity;
        uint64_t cs_denom = 1ull << cfg.cs_bits; // 16 for 12-word, 256 for 24-word
        if (capacity == 0) {
            // Expected checksum matches = batch / 2^cs_bits; add generous headroom.
            capacity = std::max<uint64_t>(4096, batch / cs_denom + 4096);
            if (opt.mode == "scan" && limit > 0) capacity = std::max<uint64_t>(capacity, std::min<uint64_t>(limit, 1ull << 20));
        }

        const bool use_metal_fastpath = (effective_backend == "metal");
#if BLOODHOUND_HAS_METAL
        if (use_metal_fastpath) {
        // Metal setup.
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) { std::cerr << "No Metal device available\n"; return 1; }
        std::string exe = argv[0];
        size_t slash = exe.find_last_of('/');
        std::string dir = (slash == std::string::npos) ? "." : exe.substr(0, slash);
        // Load the kernel source and compile it with the Metal runtime
        // compiler. This avoids requiring the optional offline Metal
        // toolchain (`xcrun metal`) to be installed.
        const char *kname = "sha256_scan.metal";
        std::string candidates[] = {dir + "/" + kname, dir + "/src/" + kname, std::string("src/") + kname};
        std::ifstream kf;
        std::string libpath;
        for (const auto &c : candidates) { kf.open(c); if (kf) { libpath = c; break; } kf.clear(); }
        if (!kf) { std::cerr << "Cannot open kernel source: " << kname << " (looked next to executable and in src/)\n"; return 1; }
        std::string ksrc((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
        NSError *err = nil;
        MTLCompileOptions *copts = [[MTLCompileOptions alloc] init];
        copts.mathMode = MTLMathModeFast;
        id<MTLLibrary> lib = [device newLibraryWithSource:[NSString stringWithUTF8String:ksrc.c_str()]
                                                  options:copts
                                                    error:&err];
        if (!lib) {
            std::cerr << "Failed to compile " << libpath << ": "
                      << (err ? [[err localizedDescription] UTF8String] : "unknown") << "\n";
            return 1;
        }
        const char *kernel_name = "scan_generic_kernel";
        id<MTLFunction> fn = [lib newFunctionWithName:[NSString stringWithUTF8String:kernel_name]];
        if (!fn) { std::cerr << kernel_name << " not found\n"; return 1; }
        id<MTLComputePipelineState> pso = [device newComputePipelineStateWithFunction:fn error:&err];
        if (!pso) {
            std::cerr << "Pipeline error: "
                      << (err ? [[err localizedDescription] UTF8String] : "unknown") << "\n";
            return 1;
        }
        id<MTLCommandQueue> queue = [device newCommandQueue];
        if (!queue) { std::cerr << "No Metal command queue\n"; return 1; }

        uint64_t max_expected = (std::min<uint64_t>(batch, count) >> cfg.cs_bits) + 4096;
        uint64_t cap_alloc = std::min<uint64_t>(capacity, std::max<uint64_t>(4096, max_expected));
        if (opt.capacity > 0) cap_alloc = opt.capacity;
        if (cap_alloc < 256) cap_alloc = 256;
        size_t match_bytes = (size_t)cap_alloc * sizeof(uint64_t);
        id<MTLBuffer> params_buf = [device newBufferWithLength:sizeof(Params) options:MTLResourceStorageModeShared];
        id<MTLBuffer> count_buf = [device newBufferWithLength:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> match_buf = [device newBufferWithLength:match_bytes options:MTLResourceStorageModeShared];
        if (!params_buf || !count_buf || !match_buf) { std::cerr << "Metal buffer allocation failed\n"; return 1; }

        // Candidate-word table for per-blank masks (buffer index 3). Always
        // bound (>=1 element) even on the unconstrained fast path.
        size_t cand_count = std::max<size_t>(1, cfg.cand_words.size());
        id<MTLBuffer> cand_buf = [device newBufferWithLength:cand_count * sizeof(uint16_t)
                                                    options:MTLResourceStorageModeShared];
        if (!cand_buf) { std::cerr << "Metal candidate buffer allocation failed\n"; return 1; }
        if (!cfg.cand_words.empty())
            memcpy([cand_buf contents], cfg.cand_words.data(), cfg.cand_words.size() * sizeof(uint16_t));

        uint32_t grid = opt.grid_threads;
        uint32_t tg = opt.tg_size;
        if (grid < tg) grid = tg;
        grid = (grid / tg) * tg;
        uint32_t max_t = (uint32_t)pso.maxTotalThreadsPerThreadgroup;
        if (tg > max_t) tg = max_t;
        MTLSize tgSize = MTLSizeMake(tg, 1, 1);

        // Target mode normally derives BIP-39 seeds with the Metal PBKDF2
        // kernel, then uses the CPU only for SLIP-0010/BIP32 key derivation.
        // Very long NFKD passphrases do not fit one SHA-512 salt block, so
        // those fall back to the CPU PBKDF2 path.
        bool use_gpu_pbkdf2 = (opt.mode == "target" && !opt.cpu_pbkdf2 &&
                               passphrase_nfkd.size() <= BIP39_GPU_MAX_PASSPHRASE);
        id<MTLComputePipelineState> seed_pso = nil;
        SeedSlot slots[2];
        if (use_gpu_pbkdf2) {
            id<MTLFunction> seed_fn = [lib newFunctionWithName:@"bip39_seed_kernel"];
            if (!seed_fn) { std::cerr << "bip39_seed_kernel not found\n"; return 1; }
            seed_pso = [device newComputePipelineStateWithFunction:seed_fn error:&err];
            if (!seed_pso) {
                std::cerr << "PBKDF2 pipeline error: "
                          << (err ? [[err localizedDescription] UTF8String] : "unknown") << "\n";
                return 1;
            }
            for (int si = 0; si < 2; ++si) {
                slots[si].pwbuf = [device newBufferWithLength:SEED_CHUNK * SEED_STRIDE
                                                      options:MTLResourceStorageModeShared];
                slots[si].seedbuf = [device newBufferWithLength:SEED_CHUNK * 64
                                                        options:MTLResourceStorageModeShared];
                slots[si].spbuf = [device newBufferWithLength:sizeof(SeedParams)
                                                      options:MTLResourceStorageModeShared];
                if (!slots[si].pwbuf || !slots[si].seedbuf || !slots[si].spbuf) {
                    std::cerr << "Metal PBKDF2 buffer allocation failed\n";
                    return 1;
                }
                slots[si].ctrs.reserve(SEED_CHUNK);
            }
        }

        auto t_begin = std::chrono::steady_clock::now();
        uint64_t done = 0;        // counter values scanned (relative to scan_start)
        uint64_t printed = cp_enabled ? cp_state.matches_written : 0; // scan matches printed
        uint64_t checksum_matches = cp_enabled ? cp_state.checksum_matches : 0;
        bool found = false;
        std::string found_phrase;
        ScopedSecureString found_phrase_guard(&found_phrase);
        std::string found_path;
        DerivedResult found_result;

        // Hybrid consumer for the checksum-valid counters in one scan batch.
        //
        // On Apple Silicon the CPU has hardware SHA-512 (FEAT_SHA512), so a few
        // CPU cores derive PBKDF2 seeds about as fast as the Metal GPU kernel.
        // Running only one of them leaves the other idle. This consumer runs
        // both at once over a single shared cursor (work stealing), so the fast
        // device naturally claims more work and the two throughputs add. The
        // GPU driver thread double-buffers its dispatches and derives keys for a
        // completed chunk while the next chunk runs on the GPU; CPU workers do
        // PBKDF2 + key derivation directly. The first thread to match a target
        // sets `stop`, which halts both sides.
        std::mutex result_mtx;
        auto consume_target = [&](const uint64_t *mt, uint32_t n) -> bool {
            if (n == 0) return false;
            std::atomic<size_t> cursor{0};
            std::atomic<bool> stop{false};

            auto set_found = [&](const std::string &ph, const DerivedResult &d) {
                std::lock_guard<std::mutex> lk(result_mtx);
                if (!stop.exchange(true)) {
                    found_phrase = ph;
                    found_path = d.path;
                    found_result = d;
                }
            };

            // CPU worker: claim small ranges, derive PBKDF2 seed + chain keys.
            const size_t CPU_GRAIN = 256;
            auto cpu_worker = [&]() {
                set_worker_thread_qos();
                unsigned char seed[64];
                ScopedSecretBytes seed_guard(seed, sizeof(seed));
                while (!stop.load(std::memory_order_relaxed)) {
                    size_t c = cursor.fetch_add(CPU_GRAIN, std::memory_order_relaxed);
                    if (c >= n) break;
                    size_t e = std::min<size_t>(c + CPU_GRAIN, n);
                    for (size_t i = c; i < e; ++i) {
                        if (stop.load(std::memory_order_relaxed)) return;
                        std::string phrase;
                        phrase_into(mt[i], cfg, phrase);
                        bool matched = false;
                        if (bip39_mnemonic_to_seed(phrase, passphrase_nfkd, seed)) {
                            for (size_t k = 0; k < paths.size(); ++k) {
                                DerivedResult d;
                                if (!derive_chain(seed, chain, addr_type, paths[k], path_strs[k], d, target.is_xpub)) continue;
                                if (derived_matches(d, target)) { set_found(phrase, d); matched = true; break; }
                            }
                        }
                        secure_wipe_string(phrase);
                        if (matched) return;
                    }
                }
            };

            // Derive chain keys for one completed GPU PBKDF2 slot.
            auto derive_slot = [&](SeedSlot &slot) {
                const unsigned char *seeds = (const unsigned char *)[slot.seedbuf contents];
                for (size_t i = 0; i < slot.ctrs.size(); ++i) {
                    if (stop.load(std::memory_order_relaxed)) return;
                    unsigned char seed[64];
                    ScopedSecretBytes seed_guard(seed, sizeof(seed));
                    memcpy(seed, seeds + i * 64, 64);
                    for (size_t k = 0; k < paths.size(); ++k) {
                        DerivedResult d;
                        if (!derive_chain(seed, chain, addr_type, paths[k], path_strs[k], d, target.is_xpub)) continue;
                        if (derived_matches(d, target)) {
                            std::string phrase;
                            ScopedSecureString phrase_guard(&phrase);
                            phrase_into(slot.ctrs[i], cfg, phrase);
                            set_found(phrase, d);
                            return;
                        }
                    }
                }
            };

            // GPU driver: double-buffered PBKDF2 over claimed SEED_CHUNK ranges.
            auto gpu_driver = [&]() {
                set_worker_thread_qos();
                uint64_t job = 0;
                bool gpu_err = false;
                while (!stop.load(std::memory_order_relaxed)) {
                    SeedSlot &slot = slots[job & 1u];
                    if (slot.busy) {
                        [slot.cb waitUntilCompleted];
                        if ([slot.cb status] == MTLCommandBufferStatusError) {
                            std::cerr << "GPU PBKDF2 error: "
                                      << ([slot.cb error] ? [[[slot.cb error] localizedDescription] UTF8String] : "unknown")
                                      << "\n";
                            gpu_err = true; slot.busy = false; break;
                        }
                        slot.busy = false;
                        derive_slot(slot);               // overlaps the other slot's GPU work
                        if (stop.load(std::memory_order_relaxed)) break;
                    }
                    size_t c = cursor.fetch_add(SEED_CHUNK, std::memory_order_relaxed);
                    if (c >= n) break;
                    size_t cnt = std::min<size_t>(SEED_CHUNK, (size_t)n - c);
                    slot.ctrs.assign(mt + c, mt + c + cnt);
                    unsigned char *pw = (unsigned char *)[slot.pwbuf contents];
                    for (size_t i = 0; i < cnt; ++i) {
                        std::string phrase;
                        phrase_into(slot.ctrs[i], cfg, phrase);
                        uint16_t len = (uint16_t)phrase.size();
                        unsigned char *rec = pw + i * SEED_STRIDE;
                        rec[0] = (unsigned char)(len & 0xff);
                        rec[1] = (unsigned char)(len >> 8);
                        memcpy(rec + 2, phrase.data(), len);
                        secure_wipe_string(phrase);
                    }
                    SeedParams sp;
                    memset(&sp, 0, sizeof(sp));
                    sp.stride = (uint32_t)SEED_STRIDE;
                    sp.base = 0;
                    sp.count = (uint32_t)cnt;
                    if (!seed_params_set_salt(sp, passphrase_nfkd)) {
                        secure_wipe(&sp, sizeof(sp));
                        std::cerr << "Internal error: GPU PBKDF2 salt overflow\n";
                        gpu_err = true;
                        break;
                    }
                    memcpy([slot.spbuf contents], &sp, sizeof(sp));
                    secure_wipe(&sp, sizeof(sp));
                    id<MTLCommandBuffer> scb = [queue commandBuffer];
                    id<MTLComputeCommandEncoder> senc = [scb computeCommandEncoder];
                    [senc setComputePipelineState:seed_pso];
                    [senc setBuffer:slot.pwbuf offset:0 atIndex:0];
                    [senc setBuffer:slot.spbuf offset:0 atIndex:1];
                    [senc setBuffer:slot.seedbuf offset:0 atIndex:2];
                    NSUInteger ngroups = (cnt + SEED_TG - 1) / SEED_TG;
                    [senc dispatchThreadgroups:MTLSizeMake(ngroups, 1, 1)
                        threadsPerThreadgroup:MTLSizeMake(SEED_TG, 1, 1)];
                    [senc endEncoding];
                    [scb commit];
                    slot.cb = scb; slot.busy = true;
                    ++job;
                }
                // Drain any in-flight slots so no Metal work outlives this call.
                for (int s = 0; s < 2; ++s) {
                    SeedSlot &slot = slots[s];
                    if (!slot.busy) continue;
                    [slot.cb waitUntilCompleted];
                    if (!gpu_err && [slot.cb status] != MTLCommandBufferStatusError
                        && !stop.load(std::memory_order_relaxed)) {
                        derive_slot(slot);
                    }
                    slot.busy = false;
                }
            };

            unsigned int hw = std::thread::hardware_concurrency();
            if (hw == 0) hw = 8;
            std::vector<std::thread> th;
            if (use_gpu_pbkdf2) {
                th.emplace_back(gpu_driver);
                // One core is left for the GPU driver, which also derives keys
                // for completed GPU chunks between dispatches.
                unsigned int ncpu = (hw > 1) ? hw - 1 : 1;
                for (unsigned int i = 0; i < ncpu; ++i) th.emplace_back(cpu_worker);
            } else {
                for (unsigned int i = 0; i < hw; ++i) th.emplace_back(cpu_worker);
            }
            for (auto &t : th) t.join();
            if (use_gpu_pbkdf2) {
                for (int s = 0; s < 2; ++s) {
                    SeedSlot &slot = slots[s];
                    if (slot.pwbuf) secure_wipe([slot.pwbuf contents], SEED_CHUNK * SEED_STRIDE);
                    if (slot.seedbuf) secure_wipe([slot.seedbuf contents], SEED_CHUNK * 64);
                    if (slot.spbuf) secure_wipe([slot.spbuf contents], sizeof(SeedParams));
                }
            }
            return stop.load();
        };

        if (!opt.quiet) {
            std::cerr << "mode=" << opt.mode
                      << " unknowns=" << cfg.nvar
                      << " search_space=" << count
                      << " start=" << opt.start
                      << " batch=" << batch
                      << " capacity=" << cap_alloc
                      << " grid=" << grid << "x" << tg
                      << " device=" << [[device name] UTF8String] << "\n";
        }

        while (done < scan_count && !found) {
            if (opt.mode == "scan" && stop_at_limit && printed >= limit) break;
            uint64_t chunk = std::min(batch, scan_count - done);
            if (opt.seconds > 0) {
                double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
                if (elapsed >= opt.seconds) break;
            }

            Params p;
            memset(&p, 0, sizeof(p));
            memcpy(p.base, cfg.base_words, sizeof(p.base));
            p.checksum = cfg.checksum;
            for (int g = 0; g < 5; ++g) {
                p.ctr_shift[g] = cfg.ctr_shift[g];
                p.var_cs_mask[g] = cfg.var_cs_mask[g];
                p.maps[g] = cfg.maps[g];
                p.cand_n[g] = cfg.cand_n[g];
                p.cand_off[g] = cfg.cand_off[g];
                p.cand_stride[g] = cfg.cand_stride[g];
            }
            p.use_cand = cfg.use_cand ? 1u : 0u;
            p.max_matches = (uint32_t)cap_alloc;
            p.start = scan_start + done;
            p.count = chunk;
            p.nvar = (uint32_t)cfg.nvar;
            p.cs_bits = (uint32_t)cfg.cs_bits;
            memcpy([params_buf contents], &p, sizeof(p));
            memset([count_buf contents], 0, sizeof(uint32_t));

            id<MTLCommandBuffer> cb = [queue commandBuffer];
            id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
            [enc setComputePipelineState:pso];
            [enc setBuffer:params_buf offset:0 atIndex:0];
            [enc setBuffer:count_buf offset:0 atIndex:1];
            [enc setBuffer:match_buf offset:0 atIndex:2];
            [enc setBuffer:cand_buf offset:0 atIndex:3];
            [enc dispatchThreadgroups:MTLSizeMake(grid / tg, 1, 1) threadsPerThreadgroup:tgSize];
            [enc endEncoding];
            [cb commit];
            [cb waitUntilCompleted];
            if ([cb status] == MTLCommandBufferStatusError) {
                std::cerr << "GPU error: " << [[[cb error] localizedDescription] UTF8String] << "\n";
                return 1;
            }

            uint32_t nm = *(uint32_t *)[count_buf contents];
            // If the kernel overflowed the buffer, matches were dropped. Grow
            // the buffer and re-run this same chunk before advancing.
            if ((uint64_t)nm > cap_alloc) {
                uint64_t newcap = (uint64_t)nm + 4096;
                id<MTLBuffer> grown = [device newBufferWithLength:(size_t)newcap * sizeof(uint64_t)
                                                          options:MTLResourceStorageModeShared];
                if (!grown) { std::cerr << "Metal buffer reallocation failed\n"; return 1; }
                match_buf = grown;
                cap_alloc = newcap;
                continue;
            }
            uint32_t use = std::min<uint32_t>(nm, (uint32_t)cap_alloc);
            const uint64_t *matches = (const uint64_t *)[match_buf contents];
            checksum_matches += nm;

            if (opt.mode == "scan") {
                for (uint32_t i = 0; i < use && printed < limit; ++i) {
                    std::string phrase;
                    ScopedSecureString phrase_guard(&phrase);
                    phrase_into(matches[i], cfg, phrase);
                    std::cout << "match[" << printed << "] ctr=" << matches[i] << " " << phrase << "\n";
                    std::cout << std::flush;
                    ++printed;
                }
            } else {
                // target mode: derive seeds + chain keys with the hybrid
                // GPU+CPU consumer (uses the CPU alone when --cpu-pbkdf2).
                if (consume_target(matches, use)) found = true;
            }

            done += chunk;
            if (!found) {
                if (!cp_flush(done, checksum_matches, printed)) return 1;
            }

            if (!opt.quiet && !found) {
                double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
                double rate = (elapsed > 0) ? (double)done / elapsed : 0.0;
                double pct = 100.0 * (double)done / (double)scan_count;
                double eta = (rate > 0) ? (double)(scan_count - done) / rate : 0.0;
                std::cerr << std::fixed << std::setprecision(2)
                          << "progress " << pct << "%  scanned=" << done
                          << "  rate=" << (rate / 1e6) << " MH/s"
                          << "  matches=" << checksum_matches
                          << "  elapsed=" << elapsed << "s  eta=" << eta << "s\n";
            }

            if (stop_at_limit && printed >= limit) break;
            if (opt.seconds > 0) {
                double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
                if (elapsed >= opt.seconds) break;
            }
        }

        if (found) {
            cp_complete();
            print_found(found_phrase, chain, addr_type, found_path, found_result, opt.quiet);
            return 0;
        }
        if (!cp_flush(done, checksum_matches, printed)) return 1;
        if (opt.mode == "target") {
            double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
            double rate = (elapsed > 0) ? (double)done / elapsed : 0.0;
            std::cerr << "No match in scanned range. scanned=" << done
                      << " checksum_matches=" << checksum_matches
                      << " elapsed=" << elapsed << "s rate=" << (rate / 1e6) << " MH/s\n";
            return 1;
        }
        double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
        if (!opt.quiet) {
            std::cerr << "Done. scanned=" << done << " checksum_matches=" << checksum_matches
                      << " elapsed=" << elapsed << "s rate=" << (done / (elapsed > 0 ? elapsed : 1) / 1e6)
                      << " MH/s\n";
        }
        return 0;
        } // end if (use_metal_fastpath)
#endif
        // Unified backend dispatch path (OpenCL GPU, CPU, or future Vulkan/CUDA backends).
        (void)use_metal_fastpath;
        (void)stop_at_limit;
        auto backend = bloodhound::create_backend(bloodhound::parse_backend(effective_backend));
        if (!backend) {
            std::cerr << "Failed to create backend '" << effective_backend << "'\n";
            return 1;
        }
        uint64_t cap_alloc = std::max<uint64_t>(256, capacity);
        if (!backend->init_scan(argv[0], opt.grid_threads, opt.tg_size, cap_alloc, cfg.cand_words)) {
            std::cerr << "Failed to initialize backend '" << effective_backend << "'\n";
            return 1;
        }
        if (!opt.quiet) {
            std::cerr << "device=" << backend->device_name() << "\n";
        }
        auto t_begin = std::chrono::steady_clock::now();
        uint64_t done_ctr = 0;
        uint64_t checksum_matches_local = cp_enabled ? cp_state.checksum_matches : 0;
        uint64_t printed_local = cp_enabled ? cp_state.matches_written : 0;
        bool found_local = false;
        std::string found_phrase_local;
        ScopedSecureString found_phrase_local_guard(&found_phrase_local);
        std::string found_path_local;
        DerivedResult found_result_local;
        std::vector<uint64_t> batch_matches;
        std::vector<std::string> batch_phrases;
        std::vector<unsigned char> batch_seeds;

        while (done_ctr < scan_count && !found_local) {
            if (opt.mode == "scan" && stop_at_limit && printed_local >= limit) break;
            if (opt.seconds > 0) {
                double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
                if (elapsed >= opt.seconds) break;
            }
            uint64_t chunk = std::min<uint64_t>(batch, scan_count - done_ctr);
            Params p{};
            memcpy(p.base, cfg.base_words, sizeof(p.base));
            p.checksum = cfg.checksum;
            for (int g = 0; g < 5; ++g) {
                p.ctr_shift[g] = cfg.ctr_shift[g];
                p.var_cs_mask[g] = cfg.var_cs_mask[g];
                p.maps[g] = cfg.maps[g];
                p.cand_n[g] = cfg.cand_n[g];
                p.cand_off[g] = cfg.cand_off[g];
                p.cand_stride[g] = cfg.cand_stride[g];
            }
            p.use_cand = cfg.use_cand ? 1u : 0u;
            p.max_matches = (uint32_t)cap_alloc;
            p.start = scan_start + done_ctr;
            p.count = chunk;
            p.nvar = (uint32_t)cfg.nvar;
            p.cs_bits = (uint32_t)cfg.cs_bits;

            uint32_t nm = 0;
            if (!backend->scan_batch(p, batch_matches, nm)) {
                std::cerr << "Backend scan error on '" << effective_backend << "'\n";
                return 1;
            }
            if ((uint64_t)nm > cap_alloc) {
                cap_alloc = (uint64_t)nm + 4096;
                if (!backend->init_scan(argv[0], opt.grid_threads, opt.tg_size, cap_alloc, cfg.cand_words)) {
                    std::cerr << "Backend re-init failed after overflow\n";
                    return 1;
                }
                continue;
            }
            checksum_matches_local += nm;

            if (opt.mode == "scan") {
                for (size_t i = 0; i < batch_matches.size() && printed_local < limit; ++i) {
                    std::string phrase;
                    phrase_into(batch_matches[i], cfg, phrase);
                    std::cout << "match[" << printed_local << "] ctr=" << batch_matches[i] << " " << phrase << "\n";
                    std::cout << std::flush;
                    secure_wipe_string(phrase);
                    ++printed_local;
                }
                done_ctr += chunk;
                if (!cp_flush(done_ctr, checksum_matches_local, printed_local)) return 1;
                if (stop_at_limit && printed_local >= limit) break;
            } else {
                const size_t n = batch_matches.size();
                batch_phrases.resize(n);
                for (size_t i = 0; i < n; ++i) phrase_into(batch_matches[i], cfg, batch_phrases[i]);
                bool have_gpu_seeds = false;
                if (!opt.cpu_pbkdf2 && backend->caps().pbkdf2 && n > 0 &&
                    passphrase_nfkd.size() <= BIP39_GPU_MAX_PASSPHRASE) {
                    batch_seeds.assign(n * 64, 0);
                    have_gpu_seeds = backend->pbkdf2_batch(batch_phrases, 0, n, passphrase_nfkd, batch_seeds.data());
                    if (!have_gpu_seeds) batch_seeds.clear();
                }
                for (size_t i = 0; i < n && !found_local; ++i) {
                    unsigned char seed_buf[64];
                    ScopedSecretBytes seed_guard(seed_buf, sizeof(seed_buf));
                    const unsigned char *seed_ptr = nullptr;
                    if (have_gpu_seeds) {
                        seed_ptr = batch_seeds.data() + i * 64;
                    } else {
                        if (!bip39_mnemonic_to_seed(batch_phrases[i], passphrase_nfkd, seed_buf)) continue;
                        seed_ptr = seed_buf;
                    }
                    for (size_t pi = 0; pi < paths.size(); ++pi) {
                        DerivedResult dr;
                        if (!derive_chain(seed_ptr, chain, addr_type, paths[pi], path_strs[pi], dr, target.is_xpub)) continue;
                        if (derived_matches(dr, target)) {
                            found_local = true;
                            found_phrase_local = batch_phrases[i];
                            found_path_local = dr.path;
                            found_result_local = dr;
                            break;
                        }
                    }
                }
                if (!batch_seeds.empty()) secure_wipe(batch_seeds.data(), batch_seeds.size());
                for (auto &bp : batch_phrases) secure_wipe_string(bp);
                done_ctr += chunk;
                if (!found_local) {
                    if (!cp_flush(done_ctr, checksum_matches_local, printed_local)) return 1;
                }
            }

            if (!opt.quiet && !found_local) {
                double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
                double rate = elapsed > 0 ? (double)done_ctr / elapsed : 0.0;
                std::cerr << "progress scanned=" << done_ctr << " matches=" << checksum_matches_local
                          << " rate=" << (rate / 1e6) << " M/s\n";
            }
        }
        {
            double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_begin).count();
            double rate = (elapsed > 0) ? (double)done_ctr / elapsed : 0.0;
            if (found_local) {
                cp_complete();
                print_found(found_phrase_local, chain, addr_type, found_path_local, found_result_local, opt.quiet);
                return 0;
            }
            if (!cp_flush(done_ctr, checksum_matches_local, printed_local)) return 1;
            if (opt.mode == "target") {
                std::cerr << "No match in scanned range. scanned=" << done_ctr
                          << " checksum_matches=" << checksum_matches_local
                          << " elapsed=" << elapsed << "s rate=" << (rate / 1e6) << " M/s\n";
                return 1;
            }
            if (!opt.quiet) {
                std::cerr << "Done. scanned=" << done_ctr << " checksum_matches=" << checksum_matches_local
                          << " elapsed=" << elapsed << "s rate=" << (rate / 1e6) << " M/s\n";
            }
            return 0;
        }
    }
}
