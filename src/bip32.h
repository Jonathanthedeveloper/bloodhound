#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "core_types.h"

// BIP-32 / SLIP-0010 key derivation helpers, exposed for the engine and for
// the correctness test suite.
bool bip32_master_seed(const unsigned char *seed, size_t seed_len,
                       unsigned char *out_key, unsigned char *out_cc);
bool bip32_master(const unsigned char seed[64], unsigned char *out_key, unsigned char *out_cc);
bool bip32_ckd(const unsigned char parent_key[32], const unsigned char parent_cc[32],
               uint32_t index, bool hardened,
               unsigned char *child_key, unsigned char *child_cc);
bool bip32_ckd_pub(const unsigned char parent_key[32], const unsigned char parent_cc[32],
                   uint32_t index, const unsigned char parent_cpub[33],
                   unsigned char *child_key, unsigned char *child_cc);

// SLIP-0010 Ed25519 (Solana/Stellar/Sui/Aptos/NEAR). All path steps must be
// hardened; returns the 32-byte child key.
bool slip10_ed25519(const unsigned char seed[64],
                    const std::vector<PathStep> &path,
                    unsigned char key_out[32]);

std::vector<PathStep> parse_path_steps(const std::string &p);
