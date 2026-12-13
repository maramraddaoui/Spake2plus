#include "aes_gcm.hpp"
#include <openssl/evp.h>
#include <memory>
#include <stdexcept>
#include <string>

namespace spake2plus::crypto {

struct CipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); }
};
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;

static void check(int ok, const char* what) {
    if (ok != 1) throw std::runtime_error(std::string("AES-GCM: ") + what + " failed");
}

static void checkParams(const Bytes& key, const Bytes& nonce) {
    if (key.size() != 32)   throw std::invalid_argument("AES-GCM key must be 32 bytes");
    if (nonce.size() != 12) throw std::invalid_argument("AES-GCM nonce must be 12 bytes");
}

static CipherCtxPtr newCtx() {
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) throw std::runtime_error("AES-GCM: EVP_CIPHER_CTX_new failed");
    return ctx;
}

AesGcmResult aes_gcm_encrypt(
    const Bytes& key,
    const Bytes& nonce,
    const Bytes& plaintext,
    const Bytes& aad)
{
    checkParams(key, nonce);
    auto ctx = newCtx();

    check(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "init");
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr), "set IV length");
    check(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()), "set key");

    int len = 0;
    if (!aad.empty())
        check(EVP_EncryptUpdate(ctx.get(), nullptr, &len, aad.data(),
                                static_cast<int>(aad.size())), "aad");

    AesGcmResult result;
    result.ciphertext.resize(plaintext.size());
    int total = 0;
    if (!plaintext.empty()) {
        check(EVP_EncryptUpdate(ctx.get(), result.ciphertext.data(), &len,
                                plaintext.data(), static_cast<int>(plaintext.size())), "encrypt");
        total = len;
    }

    uint8_t final_block[16];
    check(EVP_EncryptFinal_ex(ctx.get(), final_block, &len), "final");  // GCM emits no bytes here
    total += len;
    result.ciphertext.resize(static_cast<size_t>(total));

    result.tag.resize(16);
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, result.tag.data()), "get tag");
    return result;
}

Bytes aes_gcm_decrypt(
    const Bytes& key,
    const Bytes& nonce,
    const Bytes& ciphertext,
    const Bytes& tag,
    const Bytes& aad)
{
    checkParams(key, nonce);
    if (tag.size() != 16) throw std::invalid_argument("AES-GCM tag must be 16 bytes");
    auto ctx = newCtx();

    check(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "init");
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr), "set IV length");
    check(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()), "set key");

    int len = 0;
    if (!aad.empty())
        check(EVP_DecryptUpdate(ctx.get(), nullptr, &len, aad.data(),
                                static_cast<int>(aad.size())), "aad");

    Bytes plaintext(ciphertext.size());
    int total = 0;
    if (!ciphertext.empty()) {
        check(EVP_DecryptUpdate(ctx.get(), plaintext.data(), &len,
                                ciphertext.data(), static_cast<int>(ciphertext.size())), "decrypt");
        total = len;
    }

    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16,
                              const_cast<uint8_t*>(tag.data())), "set tag");

    uint8_t final_block[16];
    if (EVP_DecryptFinal_ex(ctx.get(), final_block, &len) <= 0)
        throw std::runtime_error("AES-GCM authentication failed — data was tampered");
    total += len;
    plaintext.resize(static_cast<size_t>(total));
    return plaintext;
}

} // namespace spake2plus::crypto
