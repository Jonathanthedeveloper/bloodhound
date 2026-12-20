#pragma once
#include "nfkd.h"
#include "core_types.h"
#include "security.h"
#include <openssl/evp.h>
#include <cstring>
#include <string>

// BIP-39 seed derivation with optional passphrase.
//
// Per BIP-39 both the mnemonic sentence and the passphrase are UTF-8 NFKD
// normalized. The PBKDF2 salt is "mnemonic" || NFKD(passphrase). An incorrect
// passphrase still yields a valid BIP-39 seed/wallet, just a different one.

static inline std::string bip39_normalize(const std::string &s) {
    return to_nfkd(s);
}

// GPUs process the salt in a single extra SHA-512 block. "mnemonic" is 8
// bytes and PBKDF2 appends INT(1) (4 bytes), leaving 115 bytes for the salt
// (107 bytes for the NFKD passphrase). Longer passphrases use the CPU path.
static const size_t BIP39_GPU_MAX_SALT = 115;
static const size_t BIP39_GPU_MAX_PASSPHRASE = BIP39_GPU_MAX_SALT - 8;

static inline bool bip39_mnemonic_to_seed(const std::string &phrase,
                                          const std::string &passphrase,
                                          unsigned char seed[64]) {
    std::string np = to_nfkd(phrase);
    std::string ns = to_nfkd(passphrase);
    std::string salt = "mnemonic";
    salt += ns;
    secure_wipe_string(ns);
    bool ok = PKCS5_PBKDF2_HMAC(np.data(), (int)np.size(),
                                (const unsigned char *)salt.data(), (int)salt.size(),
                                2048, EVP_sha512(), 64, seed) == 1;
    secure_wipe_string(np);
    secure_wipe_string(salt);
    return ok;
}

// Fill the fixed-size GPU salt block (mallocs are avoided on the hot path).
static inline bool seed_params_set_salt(SeedParams &sp,
                                        const std::string &passphrase_nfkd) {
    if (passphrase_nfkd.size() > BIP39_GPU_MAX_PASSPHRASE) return false;
    size_t slen = 8 + passphrase_nfkd.size();
    sp.salt_len = (uint32_t)slen;
    memset(sp.salt, 0, sizeof(sp.salt));
    memcpy(sp.salt, "mnemonic", 8);
    if (!passphrase_nfkd.empty())
        memcpy(sp.salt + 8, passphrase_nfkd.data(), passphrase_nfkd.size());
    return true;
}
