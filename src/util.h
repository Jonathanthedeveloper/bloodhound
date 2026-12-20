#pragma once
#include <cstddef>
#include <string>
#include <vector>
#include <functional>
#include <thread>
#include <algorithm>
#include <fstream>

inline std::string find_asset_path(const std::string &exe, const char *name) {
    size_t slash = exe.find_last_of("/\\");
    std::string dir = (slash == std::string::npos) ? "." : exe.substr(0, slash);
    std::string candidates[] = {
        dir + "/" + name,
        dir + "/src/" + name,
        std::string("src/") + name
    };
    for (const auto &c : candidates) {
        std::ifstream f(c);
        if (f) return c;
    }
    return std::string();
}

// Cross-platform hint that the current worker thread runs latency-sensitive compute.
#if defined(__APPLE__)
#include <pthread.h>
#include <sys/qos.h>
#endif
inline void set_worker_thread_qos() {
#if defined(__APPLE__)
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
#endif
}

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
