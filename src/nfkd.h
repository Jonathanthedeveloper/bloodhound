// Full UTF-8 Unicode Normalization Form KD (compatibility decomposition +
// canonical ordering). Generated tables live in nfkd_tables.h.
#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "nfkd_tables.h"

namespace unicode_nfkd_impl {

// Hangul syllable decomposition constants (Unicode Standard, section 3.12).
static const uint32_t SBase = 0xAC00;
static const uint32_t LBase = 0x1100;
static const uint32_t VBase = 0x1161;
static const uint32_t TBase = 0x11A7;
static const uint32_t LCount = 19;
static const uint32_t VCount = 21;
static const uint32_t TCount = 28;
static const uint32_t NCount = VCount * TCount;
static const uint32_t SCount = LCount * NCount;

inline uint8_t combining_class(uint32_t cp) {
    size_t lo = 0, hi = sizeof(kCccMap) / sizeof(kCccMap[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (kCccMap[mid].cp < cp) lo = mid + 1;
        else hi = mid;
    }
    if (lo < sizeof(kCccMap) / sizeof(kCccMap[0]) && kCccMap[lo].cp == cp)
        return kCccMap[lo].ccc;
    return 0;
}

inline bool find_decomp(uint32_t cp, uint32_t &off, uint8_t &len) {
    size_t lo = 0, hi = sizeof(kDecompMap) / sizeof(kDecompMap[0]);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (kDecompMap[mid].cp < cp) lo = mid + 1;
        else hi = mid;
    }
    if (lo < sizeof(kDecompMap) / sizeof(kDecompMap[0]) && kDecompMap[lo].cp == cp) {
        off = kDecompMap[lo].off;
        len = kDecompMap[lo].len;
        return true;
    }
    return false;
}

inline void decompose_cp(uint32_t cp, std::vector<uint32_t> &out) {
    if (cp >= SBase && cp < SBase + SCount) {
        uint32_t s = cp - SBase;
        out.push_back(LBase + s / NCount);
        out.push_back(VBase + (s % NCount) / TCount);
        uint32_t t = s % TCount;
        if (t) out.push_back(TBase + t);
        return;
    }
    uint32_t off = 0;
    uint8_t len = 0;
    if (find_decomp(cp, off, len)) {
        for (uint8_t i = 0; i < len; ++i)
            decompose_cp(kDecompData[off + i], out);
        return;
    }
    out.push_back(cp);
}

inline bool utf8_next(const std::string &s, size_t &i, uint32_t &cp) {
    if (i >= s.size()) return false;
    unsigned char c = (unsigned char)s[i];
    if (c < 0x80) { cp = c; ++i; return true; }
    size_t need = 0;
    uint32_t v = 0;
    if ((c & 0xE0) == 0xC0) { need = 1; v = c & 0x1F; }
    else if ((c & 0xF0) == 0xE0) { need = 2; v = c & 0x0F; }
    else if ((c & 0xF8) == 0xF0) { need = 3; v = c & 0x07; }
    else return false;
    if (i + need >= s.size()) return false;
    for (size_t k = 1; k <= need; ++k) {
        unsigned char cc = (unsigned char)s[i + k];
        if ((cc & 0xC0) != 0x80) return false;
        v = (v << 6) | (cc & 0x3F);
    }
    // Reject overlong encodings, surrogates, and out-of-range values.
    if ((need == 1 && v < 0x80) || (need == 2 && v < 0x800) ||
        (need == 3 && v < 0x10000) || v > 0x10FFFF ||
        (v >= 0xD800 && v <= 0xDFFF)) return false;
    cp = v;
    i += need + 1;
    return true;
}

inline void utf8_append(std::string &out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back((char)cp);
    } else if (cp < 0x800) {
        out.push_back((char)(0xC0 | (cp >> 6)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back((char)(0xE0 | (cp >> 12)));
        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    } else {
        out.push_back((char)(0xF0 | (cp >> 18)));
        out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    }
}
} // namespace unicode_nfkd_impl

// Normalize UTF-8 text to Unicode NFKD. Returns the input unchanged if it is
// not valid UTF-8 (invalid input can never be a valid BIP-39 word anyway).
static inline std::string to_nfkd(const std::string &s) {
    using namespace unicode_nfkd_impl;
    std::vector<uint32_t> cps;
    cps.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        uint32_t cp = 0;
        if (!utf8_next(s, i, cp)) return s;
        decompose_cp(cp, cps);
    }
    // Canonical ordering of combining marks.
    for (size_t k = 1; k < cps.size(); ++k) {
        size_t j = k;
        while (j > 0) {
            uint8_t cur = combining_class(cps[j]);
            if (cur == 0) break;
            uint8_t prev = combining_class(cps[j - 1]);
            if (prev <= cur) break;
            std::swap(cps[j - 1], cps[j]);
            --j;
        }
    }
    std::string out;
    out.reserve(s.size());
    for (uint32_t cp : cps) utf8_append(out, cp);
    return out;
}
