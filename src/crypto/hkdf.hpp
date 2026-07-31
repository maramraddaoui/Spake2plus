#pragma once
#include <vector>
#include <string>
#include <cstdint>

namespace spake2plus::crypto {

// HKDF-Extract: PRK = HMAC-Hash(salt, IKM)
std::vector<uint8_t> hkdf_extract(
    const std::vector<uint8_t>& salt,
    const std::vector<uint8_t>& ikm);

// HKDF-Expand: OKM = T(1) || T(2) || ... up to length bytes
std::vector<uint8_t> hkdf_expand(
    const std::vector<uint8_t>& prk,
    const std::vector<uint8_t>& salt,
    const std::string& info,
    size_t length);

// HMAC-SHA256
std::vector<uint8_t> hmac(
    const std::vector<uint8_t>& key,
    const std::string& message);

// Build SPAKE2+ transcript (RFC 9383 §3.3)
// All fields are length-prefixed with a 2-byte big-endian length
std::vector<uint8_t> buildTranscript(
    const std::string& idProver,
    const std::string& idVerifier,
    const std::vector<uint8_t>& shareP,
    const std::vector<uint8_t>& shareV,
    const std::vector<uint8_t>& Z,
    const std::vector<uint8_t>& V,
    const std::vector<uint8_t>& w0);

} // namespace spake2plus::crypto
