#pragma once
#include <cstddef>
#include <cstdint>
#include "types.hpp"

namespace spake2plus::crypto {

// scrypt (RFC 7914) — memory-hard password-based key derivation
Bytes scrypt(const Bytes& password, const Bytes& salt,
             uint64_t N, uint64_t r, uint64_t p, size_t length);

} // namespace spake2plus::crypto
