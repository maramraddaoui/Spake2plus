// AES-256-GCM — known-answer test and tamper detection
#include "test_framework.hpp"
#include "crypto/aes_gcm.hpp"
#include "crypto/hkdf.hpp"
#include <stdexcept>

using namespace spake2plus;
using namespace spake2plus::crypto;
using test::fromHex;

// McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)", Test Case 16
// (256-bit key, 96-bit IV, 60-byte plaintext, 20-byte AAD)
static const Bytes kKey   = fromHex("feffe9928665731c6d6a8f9467308308"
                                    "feffe9928665731c6d6a8f9467308308");
static const Bytes kNonce = fromHex("cafebabefacedbaddecaf888");
static const Bytes kPlain = fromHex("d9313225f88406e5a55909c5aff5269a"
                                    "86a7a9531534f7da2e4c303d8a318a72"
                                    "1c3c0c95956809532fcf0e2449a6b525"
                                    "b16aedf5aa0de657ba637b39");
static const Bytes kAad   = fromHex("feedfacedeadbeeffeedfacedeadbeef"
                                    "abaddad2");

TEST_CASE(gcm_known_answer_test_case_16) {
    auto result = aes_gcm_encrypt(kKey, kNonce, kPlain, kAad);
    CHECK_BYTES(result.ciphertext,
                fromHex("522dc1f099567d07f47f37a32a84427d"
                        "643a8cdcbfe5c0c97598a2bd2555d1aa"
                        "8cb08e48590dbb3da7b08b1056828838"
                        "c5f61e6393ba7a0abcc9f662"));
    CHECK_BYTES(result.tag, fromHex("76fc6ece0f4e1768cddf8853bb2d551b"));
    CHECK_BYTES(aes_gcm_decrypt(kKey, kNonce, result.ciphertext, result.tag, kAad), kPlain);
}

TEST_CASE(gcm_roundtrip_without_aad) {
    Bytes key(32, 0x42), nonce(12, 0x00);
    Bytes plaintext = to_bytes("Hello World!");
    auto result = aes_gcm_encrypt(key, nonce, plaintext);
    CHECK(result.ciphertext.size() == plaintext.size());
    CHECK(result.tag.size() == 16);
    CHECK_BYTES(aes_gcm_decrypt(key, nonce, result.ciphertext, result.tag), plaintext);
}

TEST_CASE(gcm_empty_plaintext) {
    auto result = aes_gcm_encrypt(kKey, kNonce, {}, kAad);
    CHECK(result.ciphertext.empty());
    CHECK(aes_gcm_decrypt(kKey, kNonce, {}, result.tag, kAad).empty());
}

TEST_CASE(gcm_tampered_ciphertext_rejected) {
    auto result = aes_gcm_encrypt(kKey, kNonce, kPlain, kAad);
    result.ciphertext[0] ^= 0x01;
    CHECK_THROWS(aes_gcm_decrypt(kKey, kNonce, result.ciphertext, result.tag, kAad),
                 std::runtime_error);
}

TEST_CASE(gcm_tampered_tag_rejected) {
    auto result = aes_gcm_encrypt(kKey, kNonce, kPlain, kAad);
    result.tag[15] ^= 0x80;
    CHECK_THROWS(aes_gcm_decrypt(kKey, kNonce, result.ciphertext, result.tag, kAad),
                 std::runtime_error);
}

TEST_CASE(gcm_tampered_aad_rejected) {
    auto result = aes_gcm_encrypt(kKey, kNonce, kPlain, kAad);
    Bytes aad = kAad;
    aad.back() ^= 0x01;
    CHECK_THROWS(aes_gcm_decrypt(kKey, kNonce, result.ciphertext, result.tag, aad),
                 std::runtime_error);
}

TEST_CASE(gcm_wrong_nonce_or_key_rejected) {
    auto result = aes_gcm_encrypt(kKey, kNonce, kPlain, kAad);
    Bytes nonce = kNonce;
    nonce[0] ^= 0x01;
    CHECK_THROWS(aes_gcm_decrypt(kKey, nonce, result.ciphertext, result.tag, kAad),
                 std::runtime_error);
    Bytes key = kKey;
    key[0] ^= 0x01;
    CHECK_THROWS(aes_gcm_decrypt(key, kNonce, result.ciphertext, result.tag, kAad),
                 std::runtime_error);
}

TEST_CASE(gcm_invalid_parameters_rejected) {
    CHECK_THROWS(aes_gcm_encrypt(Bytes(16, 0), kNonce, kPlain), std::invalid_argument);
    CHECK_THROWS(aes_gcm_encrypt(kKey, Bytes(8, 0), kPlain), std::invalid_argument);
    CHECK_THROWS(aes_gcm_decrypt(kKey, kNonce, kPlain, Bytes(8, 0)), std::invalid_argument);
}

TEST_MAIN("AES-256-GCM tests")
