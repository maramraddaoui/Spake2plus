#include "aes_gcm.hpp"
#include <openssl/evp.h>
#include <stdexcept>

namespace spake2plus::crypto {

AesGcmResult aes_gcm_encrypt(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& plaintext,
    const std::vector<uint8_t>& aad)
{
    if (key.size() != 32) throw std::invalid_argument("AES-GCM key must be 32 bytes");
    if (nonce.size() != 12) throw std::invalid_argument("AES-GCM nonce must be 12 bytes");

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data());

    int len = 0;
    if (!aad.empty())
        EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size()));

    AesGcmResult result;
    result.ciphertext.resize(plaintext.size());
    EVP_EncryptUpdate(ctx, result.ciphertext.data(), &len,
                      plaintext.data(), static_cast<int>(plaintext.size()));

    EVP_EncryptFinal_ex(ctx, result.ciphertext.data() + len, &len);

    result.tag.resize(16);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, result.tag.data());
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

std::vector<uint8_t> aes_gcm_decrypt(
    const std::vector<uint8_t>& key,
    const std::vector<uint8_t>& nonce,
    const std::vector<uint8_t>& ciphertext,
    const std::vector<uint8_t>& tag,
    const std::vector<uint8_t>& aad)
{
    if (key.size() != 32)  throw std::invalid_argument("AES-GCM key must be 32 bytes");
    if (nonce.size() != 12) throw std::invalid_argument("AES-GCM nonce must be 12 bytes");
    if (tag.size() != 16)   throw std::invalid_argument("AES-GCM tag must be 16 bytes");

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
    EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data());

    int len = 0;
    if (!aad.empty())
        EVP_DecryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size()));

    std::vector<uint8_t> plaintext(ciphertext.size());
    EVP_DecryptUpdate(ctx, plaintext.data(), &len,
                      ciphertext.data(), static_cast<int>(ciphertext.size()));

    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                        const_cast<uint8_t*>(tag.data()));

    int ret = EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len);
    EVP_CIPHER_CTX_free(ctx);

    if (ret <= 0)
        throw std::runtime_error("AES-GCM authentication failed — ciphertext tampered");

    return plaintext;
}

} // namespace spake2plus::crypto
