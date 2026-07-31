#pragma once
#include <vector>
#include <cstdint>

namespace spake2plus::crypto {

struct AesGcmResult {
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> tag;       // 16 bytes always
};

// AES-256-GCM encrypt
// key must be 32 bytes, nonce must be 12 bytes
// aad (additional authenticated data) may be empty
AesGcmResult aes_gcm_encrypt(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& aad = {});

// AES-256-GCM decrypt — returns plaintext or throws on auth failure
// Never ignore the return value: an exception means the ciphertext was tampered
std::vector<uint8_t> aes_gcm_decrypt(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& tag,
    const std::vector<uint8_t>& aad = {});

} // namespace spake2plus::crypto
