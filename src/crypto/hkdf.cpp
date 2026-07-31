#include "hkdf.hpp"
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <stdexcept>
#include <cstring>

namespace spake2plus::crypto {

std::vector<uint8_t> hmac(
    const std::vector<uint8_t>& key,
    const std::string& message)
{
    unsigned int len = 32;
    std::vector<uint8_t> out(len);
    if (!HMAC(EVP_sha256(),
              key.data(), static_cast<int>(key.size()),
              reinterpret_cast<const uint8_t*>(message.data()), message.size(),
              out.data(), &len))
        throw std::runtime_error("HMAC failed");
    out.resize(len);
    return out;
}

std::vector<uint8_t> hkdf_extract(
    const std::vector<uint8_t>& salt,
    const std::vector<uint8_t>& ikm)
{
    // If salt is empty, use a zero-filled string of hash length (RFC 5869 §2.2)
    std::vector<uint8_t> effective_salt = salt.empty()
        ? std::vector<uint8_t>(32, 0x00)
        : salt;

    unsigned int len = 32;
    std::vector<uint8_t> prk(len);
    if (!HMAC(EVP_sha256(),
              effective_salt.data(), static_cast<int>(effective_salt.size()),
              ikm.data(), ikm.size(),
              prk.data(), &len))
        throw std::runtime_error("HKDF-Extract: HMAC failed");
    return prk;
}

std::vector<uint8_t> hkdf_expand(
    const std::vector<uint8_t>& prk,
    const std::vector<uint8_t>& salt,
    const std::string& info,
    size_t length)
{
    // Extract first if salt provided
    std::vector<uint8_t> key = salt.empty() ? prk : hkdf_extract(salt, prk);

    // Expand: T(i) = HMAC(PRK, T(i-1) || info || i)
    const size_t hash_len = 32;
    if (length > 255 * hash_len)
        throw std::invalid_argument("HKDF-Expand: requested length too large");

    std::vector<uint8_t> okm;
    std::vector<uint8_t> T_prev;
    uint8_t counter = 1;

    while (okm.size() < length) {
        std::vector<uint8_t> input;
        input.insert(input.end(), T_prev.begin(), T_prev.end());
        input.insert(input.end(), info.begin(), info.end());
        input.push_back(counter++);

        unsigned int len = 32;
        std::vector<uint8_t> T(len);
        if (!HMAC(EVP_sha256(),
                  key.data(), static_cast<int>(key.size()),
                  input.data(), input.size(),
                  T.data(), &len))
            throw std::runtime_error("HKDF-Expand: HMAC failed");

        okm.insert(okm.end(), T.begin(), T.end());
        T_prev = T;
    }

    okm.resize(length);
    return okm;
}

std::vector<uint8_t> buildTranscript(
    const std::string& idProver,
    const std::string& idVerifier,
    const std::vector<uint8_t>& shareP,
    const std::vector<uint8_t>& shareV,
    const std::vector<uint8_t>& Z,
    const std::vector<uint8_t>& V,
    const std::vector<uint8_t>& w0)
{
    // RFC 9383 §3.3: each field is preceded by its 8-byte little-endian length
    auto appendField = [](std::vector<uint8_t>& buf, const std::vector<uint8_t>& field) {
        uint64_t len = field.size();
        for (int i = 0; i < 8; ++i)
            buf.push_back(static_cast<uint8_t>((len >> (8*i)) & 0xFF));
        buf.insert(buf.end(), field.begin(), field.end());
    };

    auto toVec = [](const std::string& s) {
        return std::vector<uint8_t>(s.begin(), s.end());
    };

    std::vector<uint8_t> transcript;
    appendField(transcript, toVec(idProver));
    appendField(transcript, toVec(idVerifier));
    appendField(transcript, shareP);
    appendField(transcript, shareV);
    appendField(transcript, Z);
    appendField(transcript, V);
    appendField(transcript, w0);
    return transcript;
}

} // namespace spake2plus::crypto
