#include "hkdf.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdexcept>

namespace spake2plus::crypto {

static const EVP_MD* evp_md(Hash hash) {
    return (hash == Hash::SHA256) ? EVP_sha256() : EVP_sha512();
}

size_t hash_length(Hash hash) {
    return (hash == Hash::SHA256) ? 32 : 64;
}

Bytes digest(Hash hash, const Bytes& data) {
    Bytes out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), out.data(), &len, evp_md(hash), nullptr) != 1)
        throw std::runtime_error("Hash computation failed");
    out.resize(len);
    return out;
}

Bytes hmac(Hash hash, const Bytes& key, const Bytes& data) {
    Bytes out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    if (!HMAC(evp_md(hash),
              key.data(), static_cast<int>(key.size()),
              data.data(), data.size(),
              out.data(), &len))
        throw std::runtime_error("HMAC failed");
    out.resize(len);
    return out;
}

Bytes hkdf_extract(Hash hash, const Bytes& salt, const Bytes& ikm) {
    // If salt is not provided, use a zero-filled string of HashLen (RFC 5869 §2.2)
    const Bytes effective_salt = salt.empty() ? Bytes(hash_length(hash), 0x00) : salt;
    return hmac(hash, effective_salt, ikm);
}

Bytes hkdf_expand(Hash hash, const Bytes& prk, const Bytes& info, size_t length) {
    const size_t hash_len = hash_length(hash);
    if (length > 255 * hash_len)
        throw std::invalid_argument("HKDF-Expand: requested length too large");

    // T(i) = HMAC(PRK, T(i-1) || info || i)
    Bytes okm;
    Bytes T;
    uint8_t counter = 1;
    while (okm.size() < length) {
        Bytes input;
        input.insert(input.end(), T.begin(), T.end());
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(counter++);
        T = hmac(hash, prk, input);
        okm.insert(okm.end(), T.begin(), T.end());
    }
    secure_wipe(T);
    okm.resize(length);
    return okm;
}

Bytes hkdf(Hash hash, const Bytes& salt, const Bytes& ikm,
           const Bytes& info, size_t length) {
    Bytes prk = hkdf_extract(hash, salt, ikm);
    Bytes okm = hkdf_expand(hash, prk, info, length);
    secure_wipe(prk);
    return okm;
}

bool constant_time_equal(const Bytes& a, const Bytes& b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

Bytes random_bytes(size_t length) {
    Bytes out(length);
    if (length > 0 && RAND_bytes(out.data(), static_cast<int>(length)) != 1)
        throw std::runtime_error("RAND_bytes failed");
    return out;
}

void secure_wipe(Bytes& buf) {
    if (!buf.empty()) OPENSSL_cleanse(buf.data(), buf.size());
}

Bytes to_bytes(const std::string& s) {
    return Bytes(s.begin(), s.end());
}

void append_length_prefixed(Bytes& out, const Bytes& field) {
    const uint64_t len = field.size();
    for (int i = 0; i < 8; ++i)
        out.push_back(static_cast<uint8_t>((len >> (8 * i)) & 0xFF));
    out.insert(out.end(), field.begin(), field.end());
}

} // namespace spake2plus::crypto
