#pragma once
#include "types.hpp"

namespace spake2plus::crypto {

struct AesGcmResult {
    Bytes ciphertext;
    Bytes tag;       // 16 bytes always
};

// AES-256-GCM encrypt
// key must be 32 bytes, nonce must be 12 bytes
// aad (additional authenticated data) may be empty
// A nonce must never be reused with the same key.
AesGcmResult aes_gcm_encrypt(
    const Bytes& key,
    const Bytes& nonce,
    const Bytes& plaintext,
    const Bytes& aad = {});

// AES-256-GCM decrypt — returns plaintext or throws std::runtime_error on
// authentication failure (tampered ciphertext, tag, nonce or aad)
Bytes aes_gcm_decrypt(
    const Bytes& key,
    const Bytes& nonce,
    const Bytes& ciphertext,
    const Bytes& tag,
    const Bytes& aad = {});

} // namespace spake2plus::crypto
