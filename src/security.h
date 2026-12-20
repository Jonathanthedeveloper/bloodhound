#pragma once
#include <cstddef>
#include <string>
#include <vector>
#include <sodium.h>

// Best-effort secret buffer clearing. sodium_memzero() is guaranteed not to be
// optimized away by the compiler.
static inline void secure_wipe(void *ptr, size_t len) {
    if (ptr && len) sodium_memzero(ptr, len);
}

static inline void secure_wipe_string(std::string &s) {
    if (!s.empty()) sodium_memzero(s.data(), s.size());
    s.clear();
}

// RAII guards for sensitive strings/buffers that live across many return paths.
struct ScopedSecureString {
    std::string *s;
    explicit ScopedSecureString(std::string *str) : s(str) {}
    ~ScopedSecureString() { if (s) secure_wipe_string(*s); }
    ScopedSecureString(const ScopedSecureString &) = delete;
    ScopedSecureString &operator=(const ScopedSecureString &) = delete;
};

struct ScopedSecretBytes {
    void *p;
    size_t n;
    ScopedSecretBytes(void *ptr, size_t len) : p(ptr), n(len) {}
    ~ScopedSecretBytes() { secure_wipe(p, n); }
    ScopedSecretBytes(const ScopedSecretBytes &) = delete;
    ScopedSecretBytes &operator=(const ScopedSecretBytes &) = delete;
};

struct ScopedSecureStrings {
    std::vector<std::string> *v;
    explicit ScopedSecureStrings(std::vector<std::string> *vec) : v(vec) {}
    ~ScopedSecureStrings() {
        if (v) for (auto &s : *v) secure_wipe_string(s);
    }
    ScopedSecureStrings(const ScopedSecureStrings &) = delete;
    ScopedSecureStrings &operator=(const ScopedSecureStrings &) = delete;
};
