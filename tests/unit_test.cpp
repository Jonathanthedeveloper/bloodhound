#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "backend.h"
#include "encoding.h"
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

    std::printf("Results: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
