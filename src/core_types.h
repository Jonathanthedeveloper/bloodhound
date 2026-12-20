#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

enum ChainKind {
    CHAIN_SOLANA = 0,
    CHAIN_ETHEREUM,
    CHAIN_BITCOIN,
    CHAIN_LITECOIN,
    CHAIN_DOGECOIN,
    CHAIN_TRON,
    CHAIN_BITCOIN_CASH,
    CHAIN_COSMOS,
    CHAIN_OSMOSIS,
    CHAIN_AKASH,
    CHAIN_CELESTIA,
    CHAIN_NEUTRON,
    CHAIN_KAVA,
    CHAIN_TERRA,
    CHAIN_SECRET,
    CHAIN_CRONOS,
    CHAIN_BNB_BEACON,
    CHAIN_RIPPLE,
    CHAIN_STELLAR,
    CHAIN_SUI,
    CHAIN_APTOS,
    CHAIN_NEAR
};

enum AddrType {
    ADDR_DEFAULT = 0,
    ADDR_P2PKH,
    ADDR_P2WPKH,
    ADDR_P2SH_P2WPKH,
    ADDR_CASHADDR
};

struct PathStep {
    uint32_t index;
    bool hardened;
};

struct DerivedResult {
    std::string address;
    std::string path;
    unsigned char priv[32] = {0};
    unsigned char pub[65] = {0};
    size_t pub_len = 0;
};

struct SeedParams {
    uint32_t stride;
    uint32_t base;
    uint32_t count;
};

static const size_t SEED_STRIDE = 256;
static const uint32_t SEED_TG = 128;
static const size_t SEED_CHUNK = 32768;

// Shared helpers used by backends.
bool bip32_master(const unsigned char seed[64], unsigned char *out_key, unsigned char *out_cc);
bool bip32_ckd(const unsigned char parent_key[32], const unsigned char parent_cc[32],
               uint32_t index, bool hardened,
               unsigned char *child_key, unsigned char *child_cc);
bool bip32_ckd_pub(const unsigned char parent_key[32], const unsigned char parent_cc[32],
                   uint32_t index, const unsigned char parent_cpub[33],
                   unsigned char *child_key, unsigned char *child_cc);
bool jac_to_affine(const unsigned char jac[96], unsigned char outx[32], unsigned char outy[32]);
bool secp_address_from_pub(ChainKind chain, AddrType addr_type,
                           const unsigned char *x, const unsigned char *y,
                           DerivedResult &out);
