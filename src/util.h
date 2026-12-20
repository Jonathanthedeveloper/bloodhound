#pragma once
#include <cstddef>
#include <string>
#include <vector>
#include <functional>
#include <thread>
#include <algorithm>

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


inline void parallel_for(size_t n, unsigned nthreads,
                         const std::function<void(size_t, size_t)> &body) {
    if (nthreads <= 1 || n < 2048) { body(0, n); return; }
    std::vector<std::thread> ts;
    size_t chunk = (n + nthreads - 1) / nthreads;
    for (unsigned t = 0; t < nthreads; ++t) {
        size_t a = (size_t)t * chunk;
        size_t b = std::min(n, a + chunk);
        if (a >= b) break;
        ts.emplace_back([&body, a, b] { body(a, b); });
    }
    for (auto &t : ts) t.join();
}
