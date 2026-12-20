#pragma once

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <openssl/sha.h>

// Canonical NFC form for the accented letters used in BIP-39 wordlists. The
// official wordlists are distributed in NFD (e.g. "a" + U+0301); recompose the
// common base+combining sequences so word lookups succeed regardless of how a
// word was typed.
static inline std::string to_nfc(const std::string &s) {
    struct Comp { unsigned char base; unsigned char cc; const char *repl; };
    static const Comp comp[] = {
        {'a', 0x81, "\xc3\xa1"}, // á
        {'e', 0x81, "\xc3\xa9"}, // é
        {'i', 0x81, "\xc3\xad"}, // í
        {'o', 0x81, "\xc3\xb3"}, // ó
        {'u', 0x81, "\xc3\xba"}, // ú
        {'n', 0x83, "\xc3\xb1"}, // ñ
        {'u', 0x83, "\xc3\xbc"}, // ü
        {'c', 0x81, "\xc3\xa7"}, // ç
        {'y', 0x81, "\xc3\xbd"}, // ý
        {'a', 0x80, "\xc3\xa0"}, // à
        {'e', 0x80, "\xc3\xa8"}, // è
        {'i', 0x80, "\xc3\xac"}, // ì
        {'o', 0x80, "\xc3\xb4"}, // ô
        {'u', 0x80, "\xc3\xb9"}, // ù
        {'s', 0x83, "\xc3\x9f"}, // ß
        {'y', 0x80, "\xc3\xbf"}, // ÿ
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x80 && i + 2 < s.size() && (unsigned char)s[i + 1] == 0xCC) {
            unsigned char m = (unsigned char)s[i + 2];
            if (m >= 0x80 && m <= 0xBF) {
                bool matched = false;
                for (const Comp &p : comp) {
                    if (p.base == c && p.cc == m) {
                        out += p.repl;
                        i += 2;
                        matched = true;
                        break;
                    }
                }
                if (matched) continue;
            }
        }
        out += s[i];
    }
    return out;
}

static inline bool parse_u64(const std::string &s, uint64_t &out) {
    if (s.empty() || s[0] == '-' || s[0] == '+') return false;
    char *end = nullptr;
    errno = 0;
    // Base 10: a leading zero must not silently mean octal.
    unsigned long long v = strtoull(s.c_str(), &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    out = (uint64_t)v;
    return true;
}

static inline std::string lower_str(std::string s) {
    for (char &c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

static inline bool parse_eth_address(const std::string &s, unsigned char out[20]) {
    std::string t = s;
    if (t.size() >= 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) t = t.substr(2);
    if (t.size() != 40) return false;
    for (size_t i = 0; i < 20; ++i) {
        int hi = -1, lo = -1;
        char a = t[2 * i], b = t[2 * i + 1];
        if (a >= '0' && a <= '9') hi = a - '0';
        else if (a >= 'a' && a <= 'f') hi = a - 'a' + 10;
        else if (a >= 'A' && a <= 'F') hi = a - 'A' + 10;
        if (b >= '0' && b <= '9') lo = b - '0';
        else if (b >= 'a' && b <= 'f') lo = b - 'a' + 10;
        else if (b >= 'A' && b <= 'F') lo = b - 'A' + 10;
        if (hi < 0 || lo < 0) return false;
        out[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

// ---------------- Base58 / Base58Check ----------------
static const char *B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static inline std::string base58_encode(const unsigned char *data, size_t len) {
    std::vector<unsigned char> digits;
    digits.reserve(len * 138 / 100 + 1);
    for (size_t i = 0; i < len; ++i) {
        unsigned int carry = data[i];
        for (size_t j = 0; j < digits.size(); ++j) {
            carry += (unsigned int)digits[j] << 8;
            digits[j] = (unsigned char)(carry % 58);
            carry /= 58;
        }
        while (carry) {
            digits.push_back((unsigned char)(carry % 58));
            carry /= 58;
        }
    }
    for (size_t i = 0; i < len && data[i] == 0; ++i) digits.push_back(0);
    std::string out;
    out.reserve(digits.size());
    for (size_t i = digits.size(); i > 0; --i) out.push_back(B58[digits[i - 1]]);
    return out;
}

static inline bool base58_decode32(const std::string &s, unsigned char out[32]) {
    unsigned char b[32];
    memset(b, 0, sizeof(b));
    for (unsigned char ch : s) {
        const char *pos = strchr(B58, ch);
        if (!pos) return false;
        unsigned int carry = (unsigned int)(pos - B58);
        for (int i = 31; i >= 0; --i) {
            carry += (unsigned int)b[i] * 58u;
            b[i] = (unsigned char)(carry & 0xffu);
            carry >>= 8;
        }
        if (carry != 0) return false; // too large for 32 bytes
    }
    if (base58_encode(b, 32) != s) return false; // non-canonical / too short
    memcpy(out, b, 32);
    return true;
}

static inline bool base58_decode_vec(const std::string &s, std::vector<unsigned char> &out) {
    if (s.empty()) return false;
    std::vector<unsigned char> b; // little-endian base-256 accumulator
    for (unsigned char ch : s) {
        const char *pos = strchr(B58, ch);
        if (!pos) return false;
        unsigned int carry = (unsigned int)(pos - B58);
        for (size_t i = 0; i < b.size(); ++i) {
            carry += (unsigned int)b[i] * 58u;
            b[i] = (unsigned char)(carry & 0xffu);
            carry >>= 8;
        }
        while (carry) {
            b.push_back((unsigned char)(carry & 0xffu));
            carry >>= 8;
        }
    }
    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == '1') ++zeros;
    out.clear();
    out.assign(zeros, 0);
    for (auto it = b.rbegin(); it != b.rend(); ++it) out.push_back(*it);
    return true;
}

static inline std::string base58check_encode(const unsigned char *payload, size_t len) {
    std::vector<unsigned char> buf(payload, payload + len);
    unsigned char h1[SHA256_DIGEST_LENGTH], h2[SHA256_DIGEST_LENGTH];
    SHA256(payload, len, h1);
    SHA256(h1, SHA256_DIGEST_LENGTH, h2);
    buf.insert(buf.end(), h2, h2 + 4);
    return base58_encode(buf.data(), buf.size());
}

static inline bool base58check_decode(const std::string &s, std::vector<unsigned char> &payload) {
    std::vector<unsigned char> buf;
    if (!base58_decode_vec(s, buf) || buf.size() < 5) return false;
    size_t plen = buf.size() - 4;
    unsigned char h1[SHA256_DIGEST_LENGTH], h2[SHA256_DIGEST_LENGTH];
    SHA256(buf.data(), plen, h1);
    SHA256(h1, SHA256_DIGEST_LENGTH, h2);
    if (memcmp(buf.data() + plen, h2, 4) != 0) return false;
    payload.assign(buf.begin(), buf.begin() + (long)plen);
    return true;
}

// ---------------- Bech32 ----------------
static inline uint32_t bech32_polymod(const std::vector<uint8_t> &v) {
    static const uint32_t GEN[5] = {
        0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u
    };
    uint32_t chk = 1;
    for (uint8_t x : v) {
        uint8_t top = (uint8_t)(chk >> 25);
        chk = ((chk & 0x1ffffffu) << 5) ^ x;
        for (int i = 0; i < 5; ++i) {
            if ((top >> i) & 1u) chk ^= GEN[i];
        }
    }
    return chk;
}

static const char *BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// Convert bytes (8-bit) to 5-bit groups, padding the last group with zeros.
static inline void bech32_8to5(const uint8_t *in, size_t n, std::vector<uint8_t> &out) {
    int acc = 0, bits = 0;
    for (size_t i = 0; i < n; ++i) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back((uint8_t)((acc >> bits) & 31));
        }
    }
    if (bits > 0) out.push_back((uint8_t)((acc << (5 - bits)) & 31));
}

static inline std::string bech32_encode_data(const std::string &hrp, const std::vector<uint8_t> &data5) {
    std::vector<uint8_t> vals;
    for (char c : hrp) vals.push_back((uint8_t)(c >> 5));
    vals.push_back(0);
    for (char c : hrp) vals.push_back((uint8_t)(c & 31));
    for (uint8_t x : data5) vals.push_back(x);
    for (int i = 0; i < 6; ++i) vals.push_back(0);
    uint32_t mod = bech32_polymod(vals) ^ 1u;
    std::vector<uint8_t> chk(6);
    for (int i = 0; i < 6; ++i) chk[i] = (uint8_t)((mod >> (5 * (5 - i))) & 31);

    std::string out = hrp + "1";
    for (uint8_t x : data5) out.push_back(BECH32_CHARSET[x]);
    for (uint8_t x : chk) out.push_back(BECH32_CHARSET[x]);
    return out;
}

// Encode a native SegWit v0 (P2WPKH) address. `prog` is the 20-byte program.
static inline std::string bech32_encode_segwit(const std::string &hrp, const std::vector<uint8_t> &prog) {
    std::vector<uint8_t> data5;
    data5.push_back(0);
    bech32_8to5(prog.data(), prog.size(), data5);
    return bech32_encode_data(hrp, data5);
}

// Encode a 20-byte payload (Cosmos SDK style, no witness version).
static inline std::string bech32_encode_20(const std::string &hrp, const uint8_t h20[20]) {
    std::vector<uint8_t> data5;
    bech32_8to5(h20, 20, data5);
    return bech32_encode_data(hrp, data5);
}

// Core bech32 decoder: validates casing/charset/checksum, returns the HRP and
// the data groups (checksum stripped).
static inline bool bech32_decode(const std::string &addr, std::string &hrp, std::vector<uint8_t> &data5) {
    bool has_lower = false, has_upper = false;
    for (unsigned char c : addr) {
        if (c >= 'a' && c <= 'z') has_lower = true;
        else if (c >= 'A' && c <= 'Z') has_upper = true;
        else if (c < 33 || c > 126) return false;
    }
    if (has_lower && has_upper) return false;
    std::string s = lower_str(addr);
    if (s.size() < 8 || s.size() > 90) return false;
    size_t sep = s.rfind('1');
    if (sep == std::string::npos || sep == 0 || sep + 7 > s.size()) return false;
    hrp = s.substr(0, sep);
    data5.clear();
    for (size_t i = sep + 1; i < s.size(); ++i) {
        const char *p = strchr(BECH32_CHARSET, s[i]);
        if (!p) return false;
        data5.push_back((uint8_t)(p - BECH32_CHARSET));
    }

    std::vector<uint8_t> pm;
    for (char c : hrp) pm.push_back((uint8_t)(c >> 5));
    pm.push_back(0);
    for (char c : hrp) pm.push_back((uint8_t)(c & 31));
    pm.insert(pm.end(), data5.begin(), data5.end());
    if (bech32_polymod(pm) != 1u) return false; // bech32, not bech32m
    if (data5.size() < 6) return false;
    data5.resize(data5.size() - 6);
    return true;
}

// Decode a native SegWit v0 (P2WPKH) address, extracting its 20-byte program.
// `expect_hrp` is "bc" (Bitcoin) or "ltc" (Litecoin).
static inline bool bech32_decode_p2wpkh(const std::string &addr, const std::string &expect_hrp,
                                        std::vector<uint8_t> &prog) {
    std::string hrp;
    std::vector<uint8_t> d5;
    if (!bech32_decode(addr, hrp, d5)) return false;
    if (hrp != expect_hrp) return false;
    if (d5.empty() || d5[0] != 0) return false; // witness version 0 only

    std::vector<uint8_t> out;
    int acc = 0, bits = 0;
    for (size_t i = 1; i < d5.size(); ++i) {
        acc = (acc << 5) | d5[i];
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            out.push_back((uint8_t)((acc >> bits) & 0xff));
        }
    }
    if (bits >= 5) return false;
    if (bits > 0 && ((acc << (8 - bits)) & 0xff) != 0) return false;
    if (out.size() != 20) return false;
    prog = out;
    return true;
}

// Decode a Cosmos SDK style bech32 address (20-byte payload, no witness byte).
static inline bool bech32_decode_20(const std::string &addr, const std::string &expect_hrp, uint8_t out[20]) {
    std::string hrp;
    std::vector<uint8_t> d5;
    if (!bech32_decode(addr, hrp, d5)) return false;
    if (hrp != expect_hrp) return false;

    std::vector<uint8_t> outv;
    int acc = 0, bits = 0;
    for (uint8_t x : d5) {
        acc = (acc << 5) | x;
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            outv.push_back((uint8_t)((acc >> bits) & 0xff));
        }
    }
    if (bits >= 5) return false;
    if (bits > 0 && ((acc << (8 - bits)) & 0xff) != 0) return false;
    if (outv.size() != 20) return false;
    memcpy(out, outv.data(), 20);
    return true;
}

// Extract just the HRP of a bech32-like string without validating the checksum.
static inline bool bech32_extract_hrp(const std::string &addr, std::string &hrp) {
    std::string s = lower_str(addr);
    size_t sep = s.rfind('1');
    if (sep == std::string::npos || sep == 0) return false;
    hrp = s.substr(0, sep);
    return true;
}

// ---------------- Ripple (XRP Ledger) base58check ----------------
static const char *RPL58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

static inline std::string base58_encode_alpha(const unsigned char *data, size_t len, const char *alpha) {
    std::vector<unsigned char> digits;
    digits.reserve(len * 138 / 100 + 1);
    for (size_t i = 0; i < len; ++i) {
        unsigned int carry = data[i];
        for (size_t j = 0; j < digits.size(); ++j) {
            carry += (unsigned int)digits[j] << 8;
            digits[j] = (unsigned char)(carry % 58);
            carry /= 58;
        }
        while (carry) {
            digits.push_back((unsigned char)(carry % 58));
            carry /= 58;
        }
    }
    for (size_t i = 0; i < len && data[i] == 0; ++i) digits.push_back(0);
    std::string out;
    out.reserve(digits.size());
    for (size_t i = digits.size(); i > 0; --i) out.push_back(alpha[digits[i - 1]]);
    return out;
}

static inline bool base58_decode_vec_alpha(const std::string &s, const char *alpha,
                                           std::vector<unsigned char> &out) {
    if (s.empty()) return false;
    std::vector<unsigned char> b;
    for (unsigned char ch : s) {
        const char *pos = strchr(alpha, ch);
        if (!pos) return false;
        unsigned int carry = (unsigned int)(pos - alpha);
        for (size_t i = 0; i < b.size(); ++i) {
            carry += (unsigned int)b[i] * 58u;
            b[i] = (unsigned char)(carry & 0xffu);
            carry >>= 8;
        }
        while (carry) {
            b.push_back((unsigned char)(carry & 0xffu));
            carry >>= 8;
        }
    }
    size_t zeros = 0;
    while (zeros < s.size() && s[zeros] == alpha[0]) ++zeros;
    out.clear();
    out.assign(zeros, 0);
    for (auto it = b.rbegin(); it != b.rend(); ++it) out.push_back(*it);
    return true;
}

static inline std::string base58check_encode_alpha(const char *alpha, const unsigned char *payload, size_t len) {
    std::vector<unsigned char> buf(payload, payload + len);
    unsigned char h1[SHA256_DIGEST_LENGTH], h2[SHA256_DIGEST_LENGTH];
    SHA256(payload, len, h1);
    SHA256(h1, SHA256_DIGEST_LENGTH, h2);
    buf.insert(buf.end(), h2, h2 + 4);
    return base58_encode_alpha(buf.data(), buf.size(), alpha);
}

static inline bool base58check_decode_alpha(const char *alpha, const std::string &s,
                                            std::vector<unsigned char> &payload) {
    std::vector<unsigned char> buf;
    if (!base58_decode_vec_alpha(s, alpha, buf) || buf.size() < 5) return false;
    size_t plen = buf.size() - 4;
    unsigned char h1[SHA256_DIGEST_LENGTH], h2[SHA256_DIGEST_LENGTH];
    SHA256(buf.data(), plen, h1);
    SHA256(h1, SHA256_DIGEST_LENGTH, h2);
    if (memcmp(buf.data() + plen, h2, 4) != 0) return false;
    payload.assign(buf.begin(), buf.begin() + (long)plen);
    return true;
}

// ---------------- Bitcoin Cash CashAddr ----------------
static const char *CASHADDR_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static inline uint64_t cashaddr_polymod(const std::vector<uint8_t> &v) {
    static const uint64_t GEN[5] = {
        0x98f2bc8e61ULL, 0x79b76d99e2ULL, 0xf33e5fb3c4ULL,
        0xae2eabe2a8ULL, 0x1e4f43e470ULL
    };
    uint64_t chk = 1;
    for (uint8_t d : v) {
        uint64_t top = chk >> 35;
        chk = ((chk & 0x07ffffffffULL) << 5) ^ d;
        for (int i = 0; i < 5; ++i) {
            if ((top >> i) & 1u) chk ^= GEN[i];
        }
    }
    return chk ^ 1;
}

static inline std::vector<uint8_t> cashaddr_expand(const std::string &hrp) {
    std::vector<uint8_t> out;
    for (char c : hrp) out.push_back((uint8_t)(c & 0x1f));
    out.push_back(0);
    return out;
}

// type: 0 = P2PKH, 1 = P2SH. hash: 20-byte hash160.
static inline std::string cashaddr_encode(const std::string &hrp, int type,
                                          const uint8_t hash[20]) {
    std::vector<uint8_t> payload;
    payload.push_back((uint8_t)(type << 3));
    for (int i = 0; i < 20; ++i) payload.push_back(hash[i]);

    std::vector<uint8_t> data5;
    int acc = 0, bits = 0;
    for (uint8_t b : payload) {
        acc = (acc << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            data5.push_back((uint8_t)((acc >> bits) & 31));
        }
    }
    if (bits > 0) data5.push_back((uint8_t)((acc << (5 - bits)) & 31));

    std::vector<uint8_t> ext = cashaddr_expand(hrp);
    ext.insert(ext.end(), data5.begin(), data5.end());
    for (int i = 0; i < 8; ++i) ext.push_back(0);
    uint64_t mod = cashaddr_polymod(ext);

    std::string out = hrp + ":";
    for (uint8_t x : data5) out.push_back(CASHADDR_CHARSET[x]);
    for (int i = 0; i < 8; ++i) out.push_back(CASHADDR_CHARSET[(mod >> (5 * (7 - i))) & 31]);
    return out;
}

// Decode a CashAddr; requires the "bitcoincash:" prefix. Returns type (0/1)
// and 20-byte hash.
static inline bool cashaddr_decode(const std::string &addr, const std::string &hrp, int &type,
                                   uint8_t hash[20]) {
    std::string s = lower_str(addr);
    std::string want = hrp + ":";
    if (s.rfind(want, 0) != 0) return false;
    s = s.substr(want.size());
    if (s.size() < 8) return false;

    std::vector<uint8_t> vals;
    for (char c : s) {
        const char *p = strchr(CASHADDR_CHARSET, c);
        if (!p) return false;
        vals.push_back((uint8_t)(p - CASHADDR_CHARSET));
    }

    std::vector<uint8_t> ext = cashaddr_expand(hrp);
    ext.insert(ext.end(), vals.begin(), vals.end());
    if (cashaddr_polymod(ext) != 0) return false;

    vals.resize(vals.size() - 8);
    std::vector<uint8_t> bytes;
    int acc = 0, bits = 0;
    for (uint8_t x : vals) {
        acc = (acc << 5) | x;
        bits += 5;
        while (bits >= 8) {
            bits -= 8;
            bytes.push_back((uint8_t)((acc >> bits) & 0xff));
        }
    }
    if (bits >= 5) return false;
    if (bits > 0 && ((acc << (8 - bits)) & 0xff) != 0) return false;
    if (bytes.size() != 21) return false;
    type = bytes[0] >> 3;
    memcpy(hash, bytes.data() + 1, 20);
    return true;
}

// ---------------- Stellar StrKey (base32 + CRC16-XModem) ----------------
static const char *B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

static inline uint16_t crc16_xmodem(const unsigned char *data, size_t len) {
    uint16_t crc = 0;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)(data[i]) << 8;
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u) : (uint16_t)(crc << 1);
        }
    }
    return crc;
}

static inline std::string base32_encode(const unsigned char *data, size_t len) {
    std::string out;
    int acc = 0, bits = 0;
    for (size_t i = 0; i < len; ++i) {
        acc = (acc << 8) | data[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(B32[(acc >> bits) & 31]);
        }
    }
    if (bits > 0) out.push_back(B32[(acc << (5 - bits)) & 31]);
    return out;
}

static inline bool base32_decode(const std::string &s, std::vector<uint8_t> &out) {
    int acc = 0, bits = 0;
    for (char c : s) {
        int v = -1;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a';
        else if (c >= '2' && c <= '7') v = c - '2' + 26;
        if (v < 0) return false;
        acc = (acc << 5) | v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((uint8_t)((acc >> bits) & 0xff));
        }
    }
    if (bits >= 5) return false;
    return true;
}

// Stellar account ID (public key) StrKey address.
static inline std::string stellar_address(const uint8_t pub[32]) {
    uint8_t payload[35];
    payload[0] = 6 << 3; // 0x30 = public key account ID
    memcpy(payload + 1, pub, 32);
    uint16_t crc = crc16_xmodem(payload, 33);
    payload[33] = (uint8_t)(crc & 0xff);
    payload[34] = (uint8_t)(crc >> 8);
    return base32_encode(payload, sizeof(payload));
}

// Stellar secret (private seed) StrKey.
static inline std::string stellar_secret(const uint8_t seed[32]) {
    uint8_t payload[35];
    payload[0] = 18 << 3; // 0x90 = secret seed
    memcpy(payload + 1, seed, 32);
    uint16_t crc = crc16_xmodem(payload, 33);
    payload[33] = (uint8_t)(crc & 0xff);
    payload[34] = (uint8_t)(crc >> 8);
    return base32_encode(payload, sizeof(payload));
}

static inline bool stellar_decode_pub(const std::string &s, uint8_t pub[32]) {
    std::vector<uint8_t> raw;
    if (!base32_decode(s, raw) || raw.size() != 35) return false;
    if (raw[0] != (6 << 3)) return false;
    uint16_t crc = (uint16_t)(raw[33] | (raw[34] << 8));
    if (crc16_xmodem(raw.data(), 33) != crc) return false;
    memcpy(pub, raw.data() + 1, 32);
    return true;
}
