#pragma once
#include <cstddef>
#include <string>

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
