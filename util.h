#pragma once
#include <cstddef>
#include <string>
#include <vector>

inline std::string hex32(const unsigned char *p, size_t n) {
    static const char *h = "0123456789abcdef";
    std::string s;
    s.resize(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s[2 * i] = h[p[i] >> 4];
        s[2 * i + 1] = h[p[i] & 15];
    }
    return s;
}


bool secp_pubkey(const unsigned char priv[32], unsigned char *out,
                 size_t outlen, size_t &out_pub_len, bool compressed);

std::vector<unsigned char> build_comb_table();
