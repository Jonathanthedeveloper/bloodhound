#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include "backend.h"
#include "bip32.h"
#include "bip39.h"
#include "checkpoint.h"
#include "encoding.h"
#include "nfkd.h"
#include "security.h"
#include "util.h"

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char *name, const char *detail = nullptr) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "FAIL: %s%s%s\n", name, detail ? " — " : "", detail ? detail : "");
    }
}

static std::string trim_copy(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}

static void replace_all(std::string &s, const std::string &from, const std::string &to) {
    if (from.empty()) return;
    size_t pos = 0;
    while ((pos = s.find(from, pos)) != std::string::npos) {
        s.replace(pos, from.size(), to);
        pos += to.size();
    }
}

static bool read_file_text(const std::string &path, std::string &out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

static bool write_file_text(const std::string &path, const std::string &text) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << text;
    return f.good();
}

static std::string source_path(const std::string &rel) {
#ifdef BLOODHOUND_SOURCE_DIR
    return std::string(BLOODHOUND_SOURCE_DIR) + "/" + rel;
#else
    return rel;
#endif
}

static bool hex_to_bytes(const std::string &hex, std::vector<unsigned char> &out) {
    if (hex.size() % 2) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back((unsigned char)((hi << 4) | lo));
    }
    return true;
}

static std::string bytes_to_hex(const unsigned char *p, size_t n) {
    static const char digits[] = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(digits[p[i] >> 4]);
        s.push_back(digits[p[i] & 0x0f]);
    }
    return s;
}

static std::vector<std::string> normalized_words(const std::string &text) {
    std::string norm = to_nfkd(text);
    std::istringstream iss(norm);
    std::vector<std::string> words;
    std::string w;
    while (iss >> w) words.push_back(w);
    return words;
}

// Minimal JSON parser used only for the bundled test-vector fixtures.
struct JsonValue {
    enum Type { Null, String, Array, Object, Number, Bool } type = Null;
    std::string str;
    std::vector<JsonValue> array;
    std::map<std::string, JsonValue> object;
    const JsonValue *get(const std::string &key) const {
        auto it = object.find(key);
        return it == object.end() ? nullptr : &it->second;
    }
};

struct JsonParser {
    explicit JsonParser(const std::string &text) : s(text) {}
    const std::string &s;
    size_t pos = 0;
    bool ok = true;

    void skip_ws() {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n'))
            ++pos;
    }
    bool consume(const char *lit) {
        size_t n = std::strlen(lit);
        if (s.compare(pos, n, lit) != 0) { ok = false; return false; }
        pos += n;
        return true;
    }
    static void append_utf8(std::string &out, uint32_t cp) {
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
    bool parse_hex4(uint32_t &out) {
        if (pos + 4 > s.size()) { ok = false; return false; }
        out = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s[pos++];
            uint32_t v = 0;
            if (c >= '0' && c <= '9') v = (uint32_t)(c - '0');
            else if (c >= 'a' && c <= 'f') v = (uint32_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v = (uint32_t)(c - 'A' + 10);
            else { ok = false; return false; }
            out = (out << 4) | v;
        }
        return true;
    }
    bool parse_string(std::string &out) {
        skip_ws();
        if (pos >= s.size() || s[pos] != '"') { ok = false; return false; }
        ++pos;
        out.clear();
        while (pos < s.size()) {
            char c = s[pos++];
            if (c == '"') return true;
            if (c != '\\') {
                if ((unsigned char)c < 0x20) { ok = false; return false; }
                out.push_back(c);
                continue;
            }
            if (pos >= s.size()) { ok = false; return false; }
            char e = s[pos++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_hex4(cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (pos + 2 > s.size() || s[pos] != '\\' || s[pos + 1] != 'u') {
                            ok = false;
                            return false;
                        }
                        pos += 2;
                        uint32_t lo = 0;
                        if (!parse_hex4(lo) || lo < 0xDC00 || lo > 0xDFFF) {
                            ok = false;
                            return false;
                        }
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        ok = false;
                        return false;
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: ok = false; return false;
            }
        }
        ok = false;
        return false;
    }
    JsonValue parse_value() {
        JsonValue v;
        skip_ws();
        if (pos >= s.size()) { ok = false; return v; }
        char c = s[pos];
        if (c == '"') {
            v.type = JsonValue::String;
            parse_string(v.str);
        } else if (c == '[') {
            v.type = JsonValue::Array;
            ++pos;
            skip_ws();
            if (pos < s.size() && s[pos] == ']') { ++pos; return v; }
            while (ok) {
                v.array.push_back(parse_value());
                skip_ws();
                if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
                if (pos < s.size() && s[pos] == ']') { ++pos; break; }
                ok = false;
                break;
            }
        } else if (c == '{') {
            v.type = JsonValue::Object;
            ++pos;
            skip_ws();
            if (pos < s.size() && s[pos] == '}') { ++pos; return v; }
            while (ok) {
                std::string key;
                if (!parse_string(key)) break;
                skip_ws();
                if (pos >= s.size() || s[pos] != ':') { ok = false; break; }
                ++pos;
                v.object[key] = parse_value();
                skip_ws();
                if (pos < s.size() && s[pos] == ',') { ++pos; continue; }
                if (pos < s.size() && s[pos] == '}') { ++pos; break; }
                ok = false;
                break;
            }
        } else if (c == 't') {
            v.type = JsonValue::Bool;
            consume("true");
        } else if (c == 'f') {
            v.type = JsonValue::Bool;
            consume("false");
        } else if (c == 'n') {
            v.type = JsonValue::Null;
            consume("null");
        } else if (c == '-' || (c >= '0' && c <= '9')) {
            v.type = JsonValue::Number;
            size_t start = pos;
            while (pos < s.size() && (s[pos] == '-' || s[pos] == '+' || s[pos] == '.' ||
                                      s[pos] == 'e' || s[pos] == 'E' ||
                                      (s[pos] >= '0' && s[pos] <= '9')))
                ++pos;
            v.str = s.substr(start, pos - start);
        } else {
            ok = false;
        }
        return v;
    }
};

static bool parse_json(const std::string &text, JsonValue &out) {
    JsonParser p(text);
    out = p.parse_value();
    p.skip_ws();
    return p.ok && p.pos == text.size();
}

static bool pubkey_compressed(const unsigned char priv[32], unsigned char out[33]) {
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *k = BN_bin2bn(priv, 32, nullptr);
    EC_POINT *pt = EC_POINT_new(group);
    bool ok = false;
    if (group && ctx && k && pt && EC_POINT_mul(group, pt, k, nullptr, nullptr, ctx) == 1) {
        size_t n = EC_POINT_point2oct(group, pt, POINT_CONVERSION_COMPRESSED, out, 33, ctx);
        ok = (n == 33);
    }
    if (pt) EC_POINT_free(pt);
    if (k) BN_free(k);
    if (ctx) BN_CTX_free(ctx);
    if (group) EC_GROUP_free(group);
    return ok;
}

static bool hash160_openssl(const unsigned char *data, size_t len, unsigned char out[20]) {
    unsigned char sha[32];
    unsigned int sha_len = 0;
    if (EVP_Digest(data, len, sha, &sha_len, EVP_sha256(), nullptr) != 1 || sha_len != 32)
        return false;
    static EVP_MD *ripemd = EVP_MD_fetch(nullptr, "RIPEMD160", nullptr);
    unsigned int rip_len = 0;
    return ripemd && EVP_Digest(sha, sizeof(sha), out, &rip_len, ripemd, nullptr) == 1 &&
           rip_len == 20;
}

static bool serialize_extended_key(bool priv, const unsigned char key[32],
                                   const unsigned char cc[32], unsigned char depth,
                                   const unsigned char parent_fp[4], uint32_t child_num,
                                   std::string &out) {
    unsigned char payload[78];
    uint32_t version = priv ? 0x0488ADE4u : 0x0488B21Eu;
    payload[0] = (unsigned char)(version >> 24);
    payload[1] = (unsigned char)(version >> 16);
    payload[2] = (unsigned char)(version >> 8);
    payload[3] = (unsigned char)version;
    payload[4] = depth;
    std::memcpy(payload + 5, parent_fp, 4);
    payload[9] = (unsigned char)(child_num >> 24);
    payload[10] = (unsigned char)(child_num >> 16);
    payload[11] = (unsigned char)(child_num >> 8);
    payload[12] = (unsigned char)child_num;
    std::memcpy(payload + 13, cc, 32);
    if (priv) {
        payload[45] = 0;
        std::memcpy(payload + 46, key, 32);
    } else {
        unsigned char pub[33] = {};
        if (!pubkey_compressed(key, pub)) return false;
        std::memcpy(payload + 45, pub, 33);
    }
    out = base58check_encode(payload, sizeof(payload));
    return !out.empty();
}

static std::string unique_temp_path(const char *tag) {
    static unsigned counter = 0;
    const char *tmpdir = std::getenv("TMPDIR");
    if (!tmpdir || !*tmpdir) tmpdir = std::getenv("TEMP");
    if (!tmpdir || !*tmpdir) tmpdir = "/tmp";
    std::string base = tmpdir;
    if (!base.empty() && base.back() != '/' && base.back() != '\\') base += "/";
    auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    base += std::string("bloodhound_unit_") + tag + "_" +
            std::to_string((long long)now) + "_" + std::to_string(++counter);
    return base;
}

void test_to_nfc() {
    check(to_nfc("abandon") == "abandon", "to_nfc ascii unchanged");
    check(to_nfc("e\xcc\x81""cole") == "\xc3\xa9""cole", "to_nfc e+acute -> U+00E9");
    check(to_nfc("n\xcc\x83") == "\xc3\xb1", "to_nfc n+tilde -> U+00F1");
    check(to_nfc("a\xcc\x80") == "\xc3\xa0", "to_nfc a+grave -> U+00E0");
    check(to_nfc("\xc3\xa9") == "\xc3\xa9", "to_nfc already nfc unchanged");
}

void test_parse_u64() {
    uint64_t v = 0;
    check(parse_u64("0", v) && v == 0, "parse_u64 zero");
    check(parse_u64("010", v) && v == 10, "parse_u64 leading zero is base-10");
    check(parse_u64("18446744073709551615", v) && v == UINT64_MAX, "parse_u64 uint64 max");
    check(!parse_u64("", v), "parse_u64 rejects empty");
    check(!parse_u64("-1", v), "parse_u64 rejects negative");
    check(!parse_u64("+1", v), "parse_u64 rejects leading plus");
    check(!parse_u64("12a", v), "parse_u64 rejects trailing alpha");
    check(!parse_u64("18446744073709551616", v), "parse_u64 rejects overflow");
}

void test_lower_str() {
    check(lower_str("AbCd123!Z") == "abcd123!z", "lower_str ascii");
    check(lower_str("") == "", "lower_str empty");
}

void test_hex32() {
    const unsigned char data[] = {0x00, 0x0f, 0xa5, 0xff};
    check(hex32(data, sizeof(data)) == "000fa5ff", "hex32 formats bytes");
    check(hex32(data, 0) == "", "hex32 empty");
}

void test_parse_eth_address() {
    unsigned char out[20] = {};
    check(parse_eth_address("0x000102030405060708090a0b0c0d0e0f10111213", out),
          "parse_eth_address lowercase 0x");
    check(out[0] == 0x00 && out[10] == 0x0a && out[19] == 0x13,
          "parse_eth_address byte values");
    check(parse_eth_address("0X000102030405060708090A0B0C0D0E0F10111213", out),
          "parse_eth_address uppercase 0X");
    check(parse_eth_address("000102030405060708090a0b0c0d0e0f10111213", out),
          "parse_eth_address without 0x");
    check(!parse_eth_address("0x1234", out), "parse_eth_address rejects short");
    check(!parse_eth_address("0x000102030405060708090a0b0c0d0e0f101112zz", out),
          "parse_eth_address rejects non-hex");
}

void test_base58() {
    const unsigned char hello[] = {'h', 'e', 'l', 'l', 'o'};
    std::string enc = base58_encode(hello, sizeof(hello));
    check(enc == "Cn8eVZg", "base58_encode known vector 'hello'");

    std::vector<unsigned char> dec;
    check(base58_decode_vec(enc, dec) &&
              dec.size() == sizeof(hello) &&
              std::memcmp(dec.data(), hello, sizeof(hello)) == 0,
          "base58_decode_vec round-trip");

    const unsigned char zlead[] = {0x00, 0x00, 0x01, 0x02};
    std::string zenc = base58_encode(zlead, sizeof(zlead));
    check(zenc.rfind("11", 0) == 0, "base58_encode preserves leading zeros");
    check(base58_decode_vec(zenc, dec) &&
              dec.size() == sizeof(zlead) &&
              std::memcmp(dec.data(), zlead, sizeof(zlead)) == 0,
          "base58_decode_vec preserves leading zeros");

    check(!base58_decode_vec("", dec), "base58_decode_vec rejects empty");
    check(!base58_decode_vec("0OIl", dec), "base58_decode_vec rejects invalid chars");

    unsigned char key[32];
    for (int i = 0; i < 32; ++i) key[i] = (unsigned char)(i * 7 + 3);
    std::string kenc = base58_encode(key, 32);
    unsigned char kdec[32] = {};
    check(base58_decode32(kenc, kdec) && std::memcmp(key, kdec, 32) == 0,
          "base58_decode32 round-trip");
    check(!base58_decode32("11111", kdec), "base58_decode32 rejects short");
    check(!base58_decode32("1" + kenc, kdec), "base58_decode32 rejects extra leading zero");
    unsigned char maxkey[32];
    std::memset(maxkey, 0xff, sizeof(maxkey));
    check(!base58_decode32(base58_encode(maxkey, 32) + "1", kdec),
          "base58_decode32 rejects 32-byte overflow");
}

void test_base58check() {
    std::vector<unsigned char> payload(21, 0x42);
    payload[0] = 0x00;
    std::string enc = base58check_encode(payload.data(), payload.size());
    std::vector<unsigned char> dec;
    check(base58check_decode(enc, dec) && dec == payload,
          "base58check round-trip");

    std::string bad = enc;
    bad.back() = (bad.back() == '1') ? '2' : '1';
    check(!base58check_decode(bad, dec), "base58check rejects tampered checksum");
    check(!base58check_decode("1111", dec), "base58check rejects too short");

    std::string rpl = base58check_encode_alpha(RPL58, payload.data(), payload.size());
    check(base58check_decode_alpha(RPL58, rpl, dec) && dec == payload,
          "ripple base58check round-trip");
    std::string rbad = rpl;
    rbad.back() = (rbad.back() == RPL58[0]) ? RPL58[1] : RPL58[0];
    check(!base58check_decode_alpha(RPL58, rbad, dec),
          "ripple base58check rejects tampered checksum");
}

void test_bech32() {
    std::vector<uint8_t> prog(20);
    for (size_t i = 0; i < 20; ++i) prog[i] = (uint8_t)(i + 1);

    std::string addr = bech32_encode_segwit("bc", prog);
    check(addr.rfind("bc1q", 0) == 0, "bech32_encode_segwit starts with bc1q");

    std::vector<uint8_t> dec;
    check(bech32_decode_p2wpkh(addr, "bc", dec) && dec == prog,
          "bech32 segwit round-trip");

    std::string upper = addr;
    for (char &c : upper) if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    check(bech32_decode_p2wpkh(upper, "bc", dec) && dec == prog,
          "bech32 segwit accepts all uppercase");

    std::string mixed = addr;
    mixed[0] = 'B';
    check(!bech32_decode_p2wpkh(mixed, "bc", dec),
          "bech32 segwit rejects mixed case");
    check(!bech32_decode_p2wpkh(addr, "ltc", dec),
          "bech32 segwit rejects wrong hrp");

    std::string bad = addr;
    bad.back() = (bad.back() == 'q') ? 'p' : 'q';
    check(!bech32_decode_p2wpkh(bad, "bc", dec),
          "bech32 segwit rejects tampered checksum");

    uint8_t h20[20];
    for (int i = 0; i < 20; ++i) h20[i] = (uint8_t)(0xa0 + i);
    std::string caddr = bech32_encode_20("cosmos", h20);
    uint8_t hdec[20] = {};
    check(caddr.rfind("cosmos1", 0) == 0, "bech32_encode_20 cosmos prefix");
    check(bech32_decode_20(caddr, "cosmos", hdec) && std::memcmp(h20, hdec, 20) == 0,
          "bech32_decode_20 round-trip");
    check(!bech32_decode_20(caddr, "osmo", hdec),
          "bech32_decode_20 rejects wrong hrp");

    std::string hrp;
    check(bech32_extract_hrp(caddr, hrp) && hrp == "cosmos",
          "bech32_extract_hrp extracts cosmos");
    check(!bech32_extract_hrp("nonesep", hrp),
          "bech32_extract_hrp rejects missing separator");
}

void test_cashaddr() {
    uint8_t hash[20];
    for (int i = 0; i < 20; ++i) hash[i] = (uint8_t)(0x10 + i);

    for (int t = 0; t <= 1; ++t) {
        std::string addr = cashaddr_encode("bitcoincash", t, hash);
        int dt = -1;
        uint8_t dhash[20] = {};
        check(addr.rfind("bitcoincash:", 0) == 0, "cashaddr prefix");
        check(cashaddr_decode(addr, "bitcoincash", dt, dhash) &&
                  dt == t && std::memcmp(hash, dhash, 20) == 0,
              t == 0 ? "cashaddr p2pkh round-trip" : "cashaddr p2sh round-trip");
    }

    std::string addr = cashaddr_encode("bitcoincash", 0, hash);
    int dt = -1;
    uint8_t dhash[20] = {};
    check(!cashaddr_decode(addr, "other", dt, dhash), "cashaddr rejects wrong prefix");
    std::string bad = addr;
    bad.back() = (bad.back() == 'q') ? 'p' : 'q';
    check(!cashaddr_decode(bad, "bitcoincash", dt, dhash), "cashaddr rejects tampered checksum");
}

void test_base32_and_stellar() {
    const unsigned char msg[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    check(crc16_xmodem(msg, sizeof(msg)) == 0x31C3u,
          "crc16_xmodem standard check value");

    std::string enc = base32_encode(msg, sizeof(msg));
    std::vector<uint8_t> dec;
    check(base32_decode(enc, dec) &&
              dec.size() == sizeof(msg) &&
              std::memcmp(dec.data(), msg, sizeof(msg)) == 0,
          "base32 round-trip");
    dec.clear();
    check(!base32_decode("0189", dec), "base32 rejects invalid chars");

    uint8_t pub[32], seed[32];
    for (int i = 0; i < 32; ++i) {
        pub[i] = (uint8_t)(i + 1);
        seed[i] = (uint8_t)(0xff - i);
    }
    std::string gaddr = stellar_address(pub);
    std::string ssec = stellar_secret(seed);
    check(!gaddr.empty() && gaddr[0] == 'G', "stellar_address starts with G");
    check(!ssec.empty() && ssec[0] == 'S', "stellar_secret starts with S");

    uint8_t pdec[32] = {};
    check(stellar_decode_pub(gaddr, pdec) && std::memcmp(pub, pdec, 32) == 0,
          "stellar_decode_pub round-trip");
    check(!stellar_decode_pub(ssec, pdec),
          "stellar_decode_pub rejects secret key");

    std::string bad = gaddr;
    bad.back() = (bad.back() == 'A') ? 'B' : 'A';
    check(!stellar_decode_pub(bad, pdec),
          "stellar_decode_pub rejects tampered checksum");
}

void test_parse_backend() {
    using bloodhound::BackendKind;
    using bloodhound::parse_backend;
    check(parse_backend("auto") == BackendKind::Auto, "parse_backend auto");
    check(parse_backend("cpu") == BackendKind::Cpu, "parse_backend cpu");
    check(parse_backend("metal") == BackendKind::Metal, "parse_backend metal");
    check(parse_backend("vulkan") == BackendKind::Vulkan, "parse_backend vulkan");
    check(parse_backend("cuda") == BackendKind::Cuda, "parse_backend cuda");
    check(parse_backend("opencl") == BackendKind::OpenCL, "parse_backend opencl");
}

void test_nfkd() {
    check(to_nfkd("") == "", "nfkd empty");
    check(to_nfkd("abandon 123") == "abandon 123", "nfkd ascii unchanged");
    check(to_nfkd("\xc3\xa9") == "e\xcc\x81", "nfkd decomposes U+00E9");
    check(to_nfkd("e\xcc\x81") == "e\xcc\x81", "nfkd keeps decomposed e+acute");
    check(to_nfkd("A\xcc\x80\xcc\xa3") == "A\xcc\xa3\xcc\x80",
          "nfkd canonically orders combining marks");
    check(to_nfkd("\xe3\x80\x80") == " ", "nfkd ideographic space -> ASCII space");
    check(to_nfkd("\xef\xbc\xa1\xef\xbc\xa2\xef\xbc\xa3\xef\xbc\x91\xef\xbc\x92\xef\xbc\x93") ==
              "ABC123",
          "nfkd fullwidth letters and digits");
    check(to_nfkd("\xef\xac\x81") == "fi", "nfkd ligature fi");
    check(to_nfkd("\xe2\x91\xa0") == "1", "nfkd circled digit one");
    check(to_nfkd("\xe3\x88\xb1") == "(\xe6\xa0\xaa)", "nfkd compatibility ideograph");
    check(to_nfkd("\xea\xb0\x80") == "\xe1\x84\x80\xe1\x85\xa1",
          "nfkd decomposes Hangul syllable");
    check(to_nfkd("\xe3\x8d\x8d\xe3\x82\xac\xe3\x83\x90\xe3\x83\xb4\xe3\x82\xa1"
                  "\xe3\x81\xb1\xe3\x81\xb0\xe3\x81\x90\xe3\x82\x9e\xe3\x81\xa1"
                  "\xe3\x81\xa2\xe5\x8d\x81\xe4\xba\xba\xe5\x8d\x81\xe8\x89\xb2") ==
              "\xe3\x83\xa1\xe3\x83\xbc\xe3\x83\x88\xe3\x83\xab\xe3\x82\xab\xe3\x82\x99"
              "\xe3\x83\x8f\xe3\x82\x99\xe3\x82\xa6\xe3\x82\x99\xe3\x82\xa1\xe3\x81\xaf"
              "\xe3\x82\x9a\xe3\x81\xaf\xe3\x82\x99\xe3\x81\x8f\xe3\x82\x99\xe3\x82\x9d"
              "\xe3\x82\x99\xe3\x81\xa1\xe3\x81\xa1\xe3\x82\x99\xe5\x8d\x81\xe4\xba\xba"
              "\xe5\x8d\x81\xe8\x89\xb2",
          "nfkd compatibility Japanese ligatures and voiced marks");
    check(to_nfkd("\xff\xfe") == "\xff\xfe", "nfkd invalid UTF-8 left unchanged");
    std::string once = to_nfkd("e\xcc\x81 \xe3\x8d\x8d");
    check(to_nfkd(once) == once, "nfkd idempotent");
}

void test_bip39_seed_and_salt() {
    const std::string mnemonic =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    unsigned char seed[64] = {};
    check(bip39_mnemonic_to_seed(mnemonic, "", seed), "bip39 empty-passphrase seed succeeds");
    check(bytes_to_hex(seed, sizeof(seed)) ==
              "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
              "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4",
          "bip39 empty-passphrase known seed");

    unsigned char trezor_seed[64] = {};
    check(bip39_mnemonic_to_seed(mnemonic, "TREZOR", trezor_seed),
          "bip39 TREZOR seed succeeds");
    check(bytes_to_hex(trezor_seed, sizeof(trezor_seed)) ==
              "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
              "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
          "bip39 TREZOR known seed");

    unsigned char nfc_seed[64] = {}, nfd_seed[64] = {};
    check(bip39_mnemonic_to_seed(mnemonic, "\xc3\xa9", nfc_seed), "bip39 NFC passphrase seed");
    check(bip39_mnemonic_to_seed(mnemonic, "e\xcc\x81", nfd_seed),
          "bip39 NFD passphrase seed");
    check(std::memcmp(nfc_seed, nfd_seed, sizeof(nfc_seed)) == 0,
          "bip39 NFC and NFD passphrases produce same seed");
    check(std::memcmp(nfc_seed, seed, sizeof(nfc_seed)) != 0,
          "bip39 non-empty passphrase differs from empty");

    unsigned char wrong_seed[64] = {};
    check(bip39_mnemonic_to_seed(mnemonic, "wrong passphrase", wrong_seed),
          "bip39 wrong passphrase still derives a seed");
    check(std::memcmp(wrong_seed, seed, sizeof(seed)) != 0 &&
              std::memcmp(wrong_seed, trezor_seed, sizeof(seed)) != 0,
          "bip39 wrong passphrase yields a different seed");

    SeedParams sp{};
    std::string pp = "TREZOR";
    check(seed_params_set_salt(sp, pp), "gpu salt accepts passphrase");
    check(sp.salt_len == 14 && std::memcmp(sp.salt, "mnemonicTREZOR", 14) == 0 &&
              sp.salt[14] == 0,
          "gpu salt layout matches mnemonic+passphrase");
    std::memset(&sp, 0, sizeof(sp));
    std::string empty_pp;
    check(seed_params_set_salt(sp, empty_pp) && sp.salt_len == 8 &&
              std::memcmp(sp.salt, "mnemonic", 8) == 0,
          "gpu salt default empty passphrase");
    std::string max_pp(BIP39_GPU_MAX_PASSPHRASE, 'x');
    std::memset(&sp, 0, sizeof(sp));
    check(seed_params_set_salt(sp, max_pp) &&
              sp.salt_len == BIP39_GPU_MAX_PASSPHRASE + 8,
          "gpu salt accepts maximum passphrase length");
    std::string too_long(BIP39_GPU_MAX_PASSPHRASE + 1, 'x');
    check(!seed_params_set_salt(sp, too_long),
          "gpu salt rejects passphrase longer than one block");
}

static bool load_bip39_fixture(JsonValue &root) {
    std::string text;
    if (!read_file_text(source_path("test-vectors/bip39_vectors.json"), text)) return false;
    return parse_json(text, root);
}

void test_bip39_official_vectors() {
    JsonValue root;
    check(load_bip39_fixture(root), "load bip39 official fixture");
    check(root.type == JsonValue::Object, "bip39 fixture is object");

    static const char *langs[] = {"english", "spanish", "french", "italian",
                                  "portuguese", "czech", "japanese", "korean"};
    for (const char *lang : langs) {
        const JsonValue *vecs = root.get(lang);
        bool has_vectors = vecs && vecs->type == JsonValue::Array && vecs->array.size() == 24;
        check(has_vectors, "bip39 fixture language has 24 vectors", lang);
        if (!has_vectors) continue;

        std::string wl_text;
        bool wl_read = read_file_text(source_path(std::string("wordlists/") + lang + ".txt"), wl_text);
        check(wl_read, "bundled wordlist readable", lang);
        std::set<std::string> words;
        size_t wl_count = 0;
        if (wl_read) {
            std::istringstream iss(wl_text);
            std::string line;
            while (std::getline(iss, line)) {
                line = trim_copy(line);
                if (line.empty()) continue;
                ++wl_count;
                words.insert(to_nfkd(line));
            }
        }
        check(wl_count == 2048, "bundled wordlist has 2048 entries", lang);
        check(words.size() == wl_count && wl_count == 2048,
              "bundled wordlist entries are unique after NFKD", lang);

        bool all_words_ok = true;
        bool all_seeds_ok = true;
        bool all_xprv_ok = true;
        bool passphrase_diffs_ok = true;
        for (size_t vi = 0; vi < vecs->array.size(); ++vi) {
            const JsonValue &row = vecs->array[vi];
            if (row.type != JsonValue::Array || row.array.size() != 4 ||
                row.array[0].type != JsonValue::String ||
                row.array[1].type != JsonValue::String ||
                row.array[2].type != JsonValue::String ||
                row.array[3].type != JsonValue::String) {
                all_words_ok = all_seeds_ok = all_xprv_ok = false;
                continue;
            }
            const std::string &mnemonic = row.array[1].str;
            const std::string &seed_hex = row.array[2].str;
            const std::string &xprv = row.array[3].str;
            std::vector<std::string> mw = normalized_words(mnemonic);
            if (mw.empty()) all_words_ok = false;
            for (const auto &w : mw) {
                if (words.find(w) == words.end()) all_words_ok = false;
            }

            std::vector<unsigned char> expected_seed;
            if (!hex_to_bytes(seed_hex, expected_seed) || expected_seed.size() != 64) {
                all_seeds_ok = false;
                continue;
            }
            unsigned char seed[64] = {};
            if (!bip39_mnemonic_to_seed(mnemonic, "TREZOR", seed) ||
                std::memcmp(seed, expected_seed.data(), sizeof(seed)) != 0)
                all_seeds_ok = false;

            unsigned char master_key[32], master_cc[32];
            std::string got_xprv;
            unsigned char zero_fp[4] = {0};
            if (!bip32_master_seed(seed, sizeof(seed), master_key, master_cc) ||
                !serialize_extended_key(true, master_key, master_cc, 0, zero_fp, 0, got_xprv) ||
                got_xprv != xprv)
                all_xprv_ok = false;

            if (vi == 0) {
                unsigned char empty_seed[64] = {}, wrong_seed[64] = {};
                if (!bip39_mnemonic_to_seed(mnemonic, "", empty_seed) ||
                    !bip39_mnemonic_to_seed(mnemonic, "wrong passphrase", wrong_seed) ||
                    std::memcmp(empty_seed, seed, sizeof(seed)) == 0 ||
                    std::memcmp(wrong_seed, seed, sizeof(seed)) == 0 ||
                    std::memcmp(wrong_seed, empty_seed, sizeof(seed)) == 0)
                    passphrase_diffs_ok = false;
            }
        }
        check(all_words_ok, "bip39 vector words exist in wordlist", lang);
        check(all_seeds_ok, "bip39 official seed vectors match", lang);
        check(all_xprv_ok, "bip39 official master xprv vectors match", lang);
        check(passphrase_diffs_ok, "bip39 empty/wrong passphrase differ from TREZOR", lang);
    }
}

void test_bip39_japanese_vectors() {
    std::string text;
    check(read_file_text(source_path("test-vectors/bip39_japanese_vectors.json"), text),
          "load japanese BIP-39 fixture");
    JsonValue root;
    check(parse_json(text, root), "parse japanese BIP-39 fixture");
    bool has_vecs = root.type == JsonValue::Array && root.array.size() == 24;
    check(has_vecs, "japanese fixture has 24 vectors");
    if (!has_vecs) return;

    bool all_seeds_ok = true, all_ascii_ok = true, all_xprv_ok = true;
    bool pass_diff_ok = true;
    for (size_t vi = 0; vi < root.array.size(); ++vi) {
        const JsonValue &row = root.array[vi];
        if (row.type != JsonValue::Object) { all_seeds_ok = all_ascii_ok = all_xprv_ok = false; continue; }
        const JsonValue *jm = row.get("mnemonic");
        const JsonValue *jp = row.get("passphrase");
        const JsonValue *js = row.get("seed");
        const JsonValue *jx = row.get("bip32_xprv");
        if (!jm || !jp || !js || !jx || jm->type != JsonValue::String ||
            jp->type != JsonValue::String || js->type != JsonValue::String ||
            jx->type != JsonValue::String) {
            all_seeds_ok = all_ascii_ok = all_xprv_ok = false;
            continue;
        }
        const std::string &mnemonic = jm->str;
        const std::string &passphrase = jp->str;
        std::vector<unsigned char> expected;
        if (!hex_to_bytes(js->str, expected) || expected.size() != 64) {
            all_seeds_ok = false;
            continue;
        }
        unsigned char seed[64] = {};
        if (!bip39_mnemonic_to_seed(mnemonic, passphrase, seed) ||
            std::memcmp(seed, expected.data(), sizeof(seed)) != 0)
            all_seeds_ok = false;

        std::string ascii = mnemonic;
        replace_all(ascii, "\xe3\x80\x80", " ");
        unsigned char seed_ascii[64] = {};
        if (!bip39_mnemonic_to_seed(ascii, passphrase, seed_ascii) ||
            std::memcmp(seed_ascii, expected.data(), sizeof(seed_ascii)) != 0)
            all_ascii_ok = false;

        unsigned char master_key[32], master_cc[32];
        std::string got_xprv;
        unsigned char zero_fp[4] = {0};
        if (!bip32_master_seed(seed, sizeof(seed), master_key, master_cc) ||
            !serialize_extended_key(true, master_key, master_cc, 0, zero_fp, 0, got_xprv) ||
            got_xprv != jx->str)
            all_xprv_ok = false;

        if (vi == 0) {
            unsigned char empty_seed[64] = {};
            if (!bip39_mnemonic_to_seed(mnemonic, "", empty_seed) ||
                std::memcmp(empty_seed, seed, sizeof(seed)) == 0)
                pass_diff_ok = false;
        }
    }
    check(all_seeds_ok, "japanese official NFKD passphrase seed vectors match");
    check(all_ascii_ok, "japanese ideographic space maps to ASCII space");
    check(all_xprv_ok, "japanese official master xprv vectors match");
    check(pass_diff_ok, "japanese non-empty passphrase differs from empty");
}

void test_bip32_official_vectors() {
    std::string text;
    check(read_file_text(source_path("test-vectors/bip32_vectors.txt"), text),
          "load BIP-32 fixture");
    struct Entry {
        std::string path;
        std::string xpub;
        std::string xprv;
    };
    struct Vector {
        std::vector<unsigned char> seed;
        std::vector<Entry> entries;
    };
    std::vector<Vector> vectors;
    bool in_section = false;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string seed_prefix = "Seed (hex): ";
        if (line.rfind(seed_prefix, 0) == 0) {
            Vector v;
            std::string seed_hex = trim_copy(line.substr(seed_prefix.size()));
            if (hex_to_bytes(seed_hex, v.seed)) {
                vectors.push_back(v);
                in_section = true;
            } else {
                in_section = false;
            }
            continue;
        }
        if (line.rfind("===Test vector", 0) == 0) {
            in_section = false;
            continue;
        }
        if (!in_section || vectors.empty()) continue;
        const std::string chain_prefix = "* Chain ";
        if (line.rfind(chain_prefix, 0) == 0) {
            Entry e;
            e.path = trim_copy(line.substr(chain_prefix.size()));
            replace_all(e.path, "<sub>H</sub>", "H");
            vectors.back().entries.push_back(e);
            continue;
        }
        const std::string pub_prefix = "** ext pub: ";
        const std::string prv_prefix = "** ext prv: ";
        if (line.rfind(pub_prefix, 0) == 0 && !vectors.back().entries.empty()) {
            vectors.back().entries.back().xpub = trim_copy(line.substr(pub_prefix.size()));
        } else if (line.rfind(prv_prefix, 0) == 0 && !vectors.back().entries.empty()) {
            vectors.back().entries.back().xprv = trim_copy(line.substr(prv_prefix.size()));
        }
    }
    check(vectors.size() == 4, "BIP-32 fixture has 4 seed vectors");
    size_t entry_count = 0;
    for (const auto &v : vectors) entry_count += v.entries.size();
    check(entry_count == 17, "BIP-32 fixture has 17 chain entries");

    bool ckd_pub_matches = true;
    for (const auto &v : vectors) {
        unsigned char master_key[32] = {}, master_cc[32] = {};
        bool master_ok = bip32_master_seed(v.seed.data(), v.seed.size(), master_key, master_cc);
        check(master_ok, "bip32 master derivation succeeds");
        if (!master_ok) continue;
        for (const auto &e : v.entries) {
            std::vector<PathStep> steps = parse_path_steps(e.path);
            unsigned char key[32], cc[32];
            std::memcpy(key, master_key, 32);
            std::memcpy(cc, master_cc, 32);
            unsigned char depth = 0;
            unsigned char parent_fp[4] = {0};
            uint32_t child_num = 0;
            bool ok = true;
            for (const auto &step : steps) {
                unsigned char parent_pub[33] = {};
                if (!pubkey_compressed(key, parent_pub)) { ok = false; break; }
                unsigned char child_key[32] = {}, child_cc[32] = {};
                if (!bip32_ckd(key, cc, step.index, step.hardened, child_key, child_cc)) {
                    ok = false;
                    break;
                }
                if (!step.hardened) {
                    unsigned char pub_child_key[32] = {}, pub_child_cc[32] = {};
                    if (!bip32_ckd_pub(key, cc, step.index, parent_pub,
                                       pub_child_key, pub_child_cc) ||
                        std::memcmp(pub_child_key, child_key, 32) != 0 ||
                        std::memcmp(pub_child_cc, child_cc, 32) != 0)
                        ckd_pub_matches = false;
                }
                unsigned char fp[20] = {};
                if (!hash160_openssl(parent_pub, sizeof(parent_pub), fp)) {
                    ok = false;
                    break;
                }
                std::memcpy(parent_fp, fp, 4);
                child_num = step.index | (step.hardened ? 0x80000000u : 0u);
                ++depth;
                std::memcpy(key, child_key, 32);
                std::memcpy(cc, child_cc, 32);
            }
            std::string got_pub, got_prv;
            if (ok) {
                ok = serialize_extended_key(false, key, cc, depth, parent_fp, child_num, got_pub) &&
                     serialize_extended_key(true, key, cc, depth, parent_fp, child_num, got_prv);
            }
            check(ok && got_pub == e.xpub, "bip32 official xpub matches", e.path.c_str());
            check(ok && got_prv == e.xprv, "bip32 official xprv matches", e.path.c_str());
        }
    }
    check(ckd_pub_matches, "bip32_ckd_pub matches bip32_ckd for non-hardened children");

    auto p = parse_path_steps("m/44'/60'/0'/0/5");
    check(p.size() == 5 && p[0].index == 44 && p[0].hardened &&
              p[1].index == 60 && p[1].hardened && p[2].index == 0 && p[2].hardened &&
              p[3].index == 0 && !p[3].hardened && p[4].index == 5 && !p[4].hardened,
          "parse_path_steps parses BIP-44 path");
    auto p2 = parse_path_steps("m/0h/1H/2");
    check(p2.size() == 3 && p2[0].hardened && p2[1].hardened && !p2[2].hardened,
          "parse_path_steps accepts h and H hardened markers");

    unsigned char seed64[64] = {};
    for (int i = 0; i < 64; ++i) seed64[i] = (unsigned char)(i * 3 + 1);
    unsigned char k1[32], c1[32], k2[32], c2[32];
    check(bip32_master(seed64, k1, c1) && bip32_master_seed(seed64, 64, k2, c2) &&
              std::memcmp(k1, k2, 32) == 0 && std::memcmp(c1, c2, 32) == 0,
          "bip32_master wraps 64-byte bip32_master_seed");
}

void test_checkpoint() {
    check(checkpoint_config_hash("mode=scan\ntemplate=7:abandon\n") ==
              "8f44f4361be716037f4167187e8c5632772482e34969d48a9e788cec2f7b12cc",
          "checkpoint_config_hash known SHA-256");
    check(checkpoint_config_hash("a") != checkpoint_config_hash("b"),
          "checkpoint_config_hash changes with input");
    check(checkpoint_config_hash("a").size() == 64,
          "checkpoint_config_hash is 64 hex chars");

    std::string path = unique_temp_path("cp");
    std::string tmp_path = path + ".tmp";
    std::remove(path.c_str());
    std::remove(tmp_path.c_str());
    CheckpointState st;
    st.mode = "target";
    st.chain = "ethereum";
    st.address_type = "default";
    st.paths = "m/44'/60'/0'/0/0";
    st.config_hash = checkpoint_config_hash("mode=target\ntarget=public-hash-only\n");
    st.nwords = 12;
    st.cs_bits = 4;
    st.total = 2048;
    st.start = 100;
    st.count = 1000;
    st.done = 42;
    st.next_counter = 142;
    st.checksum_matches = 13;
    st.matches_written = 7;

    std::string err;
    CheckpointState loaded;
    check(!checkpoint_exists(path), "checkpoint_exists false before save");
    check(!checkpoint_load(path, loaded, err) && !err.empty(),
          "checkpoint_load missing file fails");
    check(checkpoint_save(path, st, err), "checkpoint_save writes file");
    check(checkpoint_exists(path), "checkpoint_exists true after save");
    check(!checkpoint_exists(tmp_path), "checkpoint_save leaves no .tmp file");
    check(checkpoint_load(path, loaded, err), "checkpoint_load round-trip succeeds");
    check(loaded.version == 1 && loaded.mode == st.mode && loaded.chain == st.chain &&
              loaded.address_type == st.address_type && loaded.paths == st.paths &&
              loaded.config_hash == st.config_hash && loaded.nwords == st.nwords &&
              loaded.cs_bits == st.cs_bits && loaded.total == st.total &&
              loaded.start == st.start && loaded.count == st.count &&
              loaded.done == st.done && loaded.next_counter == st.next_counter &&
              loaded.checksum_matches == st.checksum_matches &&
              loaded.matches_written == st.matches_written,
          "checkpoint_load restores all fields");

    std::string content;
    check(read_file_text(path, content), "read checkpoint file");
    check(content.rfind("# bloodhound checkpoint v1", 0) == 0,
          "checkpoint has version comment/header");
    check(content.find("\npassphrase=") == std::string::npos &&
              content.find("\nphrase=") == std::string::npos,
          "checkpoint has no passphrase or phrase fields");

    st.done = 50;
    st.next_counter = 150;
    st.matches_written = 8;
    check(checkpoint_save(path, st, err), "checkpoint_save overwrites atomically");
    check(!checkpoint_exists(tmp_path), "checkpoint overwrite leaves no .tmp file");
    loaded = CheckpointState();
    check(checkpoint_load(path, loaded, err) && loaded.done == 50 &&
              loaded.next_counter == 150 && loaded.matches_written == 8,
          "checkpoint overwrite loads updated progress");

    std::string valid =
        "# test checkpoint\n"
        "version=1\n"
        "mode=scan\n"
        "chain=solana\n"
        "address_type=default\n"
        "paths=\n"
        "nwords=12\n"
        "cs_bits=4\n"
        "total=2048\n"
        "start=0\n"
        "count=10\n"
        "done=5\n"
        "next_counter=5\n"
        "checksum_matches=1\n"
        "matches_written=0\n"
        "config_hash=" + std::string(64, 'a') + "\n";

    auto expect_bad = [&](const char *name, const std::string &text) {
        std::string p = unique_temp_path("badcp");
        bool wrote = write_file_text(p, text);
        CheckpointState tmp;
        std::string e;
        bool loaded_ok = checkpoint_load(p, tmp, e);
        check(wrote && !loaded_ok && !e.empty(), name);
        std::remove(p.c_str());
    };

    {
        std::string p = unique_temp_path("goodcp");
        write_file_text(p, valid);
        CheckpointState tmp;
        std::string e;
        check(checkpoint_load(p, tmp, e) && tmp.done == 5 && tmp.count == 10,
              "checkpoint parser accepts valid synthetic file");
        std::remove(p.c_str());
    }
    expect_bad("checkpoint rejects empty file", "");
    {
        std::string bad = valid;
        replace_all(bad, "version=1\n", "");
        expect_bad("checkpoint rejects missing version", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, "version=1\n", "version=2\n");
        expect_bad("checkpoint rejects unsupported version", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, "config_hash=" + std::string(64, 'a') + "\n", "");
        expect_bad("checkpoint rejects missing config_hash", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, std::string(64, 'a'), std::string(63, 'a'));
        expect_bad("checkpoint rejects short config_hash", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, "done=5\n", "done=11\n");
        expect_bad("checkpoint rejects done > count", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, "next_counter=5\n", "next_counter=6\n");
        expect_bad("checkpoint rejects next_counter mismatch", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, "done=5\n", "done=abc\n");
        expect_bad("checkpoint rejects non-numeric done", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, "total=2048\n", "total=-1\n");
        expect_bad("checkpoint rejects negative total", bad);
    }
    {
        std::string bad = valid;
        replace_all(bad, "config_hash=", "config_hash=xyz");
        expect_bad("checkpoint rejects long/invalid config_hash", bad);
    }

    std::string nodir = unique_temp_path("nodir") + "/nested/check.cp";
    std::string e;
    CheckpointState tmp;
    check(!checkpoint_save(nodir, st, e) && !e.empty(),
          "checkpoint_save fails cleanly when directory is missing");

    std::remove(path.c_str());
    std::remove(tmp_path.c_str());
}

void test_security() {
    unsigned char buf[16];
    std::memset(buf, 0xAA, sizeof(buf));
    secure_wipe(buf, sizeof(buf));
    bool wiped = true;
    for (unsigned char c : buf) if (c != 0) wiped = false;
    check(wiped, "secure_wipe zeroes bytes");
    secure_wipe(nullptr, 0);
    secure_wipe(buf, 0);
    check(true, "secure_wipe handles null/zero length");

    std::string secret = "correct horse battery staple and some more secret words";
    const char *sp = secret.data();
    size_t sn = secret.size();
    secure_wipe_string(secret);
    bool str_wiped = true;
    for (size_t i = 0; i < sn; ++i) if (sp[i] != 0) str_wiped = false;
    check(secret.empty() && str_wiped, "secure_wipe_string clears and zeroes content");

    unsigned char guarded[32];
    std::memset(guarded, 0x55, sizeof(guarded));
    {
        ScopedSecretBytes guard(guarded, sizeof(guarded));
        guarded[0] = 0x99;
    }
    bool guard_wiped = true;
    for (unsigned char c : guarded) if (c != 0) guard_wiped = false;
    check(guard_wiped, "ScopedSecretBytes wipes on scope exit");

    std::string s = "mnemonic phrase guarded by RAII scope secret";
    const char *gp = s.data();
    size_t gn = s.size();
    {
        ScopedSecureString guard(&s);
    }
    bool raii_wiped = true;
    for (size_t i = 0; i < gn; ++i) if (gp[i] != 0) raii_wiped = false;
    check(s.empty() && raii_wiped, "ScopedSecureString wipes on scope exit");
}

} // namespace

int main() {
    test_to_nfc();
    test_parse_u64();
    test_lower_str();
    test_hex32();
    test_parse_eth_address();
    test_base58();
    test_base58check();
    test_bech32();
    test_cashaddr();
    test_base32_and_stellar();
    test_parse_backend();
    test_nfkd();
    test_bip39_seed_and_salt();
    test_bip39_official_vectors();
    test_bip39_japanese_vectors();
    test_bip32_official_vectors();
    test_checkpoint();
    test_security();

    std::printf("Results: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
