#include "crypto/hkdf.hpp"
#include <cassert>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <string>

// RFC 5869 Appendix A — Test Vector 1 (HMAC-SHA-256)
// https://datatracker.ietf.org/doc/html/rfc5869#appendix-A

static std::vector<uint8_t> fromHex(const std::string& hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return out;
}

void test_hkdf_rfc5869_vector1() {
    // IKM  = 0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b (22 octets)
    // salt = 0x000102030405060708090a0b0c (13 octets)
    // info = 0xf0f1f2f3f4f5f6f7f8f9 (10 octets)
    // L    = 42 octets
    // OKM  = 0x3cb25f25faacd57a90434f64d0362f2a...

    auto ikm  = fromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    auto salt = fromHex("000102030405060708090a0b0c");
    std::string info_hex = "f0f1f2f3f4f5f6f7f8f9";
    std::string info(info_hex.size() / 2, '\0');
    auto info_bytes = fromHex(info_hex);
    std::string info_str(info_bytes.begin(), info_bytes.end());

    auto expected_okm = fromHex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865");

    auto prk = spake2plus::crypto::hkdf_extract(salt, ikm);
    auto okm = spake2plus::crypto::hkdf_expand(prk, {}, info_str, 42);

    assert(okm == expected_okm && "HKDF RFC 5869 test vector 1 failed");
    std::cout << "  ✓ HKDF matches RFC 5869 test vector 1\n";
}

//int main() {
//    std::cout << "\nHKDF unit tests\n";
//    std::cout << std::string(40, '-') << "\n";
//    test_hkdf_rfc5869_vector1();
//    std::cout << std::string(40, '-') << "\n";
//    std::cout << "All HKDF tests passed ✓\n\n";
//    return 0;
//}


