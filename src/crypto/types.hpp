#pragma once
#include <vector>
#include <cstdint>

namespace spake2plus {

using Bytes = std::vector<uint8_t>;

// Supported elliptic curves (RFC 9383 §4, Table 1)
enum class Curve { P256, P384 };

// Supported hash algorithms — also selects HKDF-<Hash> and HMAC-<Hash>
enum class Hash { SHA256, SHA512 };

} // namespace spake2plus
