#pragma once
#include <string>
#include <cstddef>
#include "types.hpp"

namespace spake2plus::crypto {

// Output length of the hash function in bytes (32 for SHA-256, 64 for SHA-512)
size_t hash_length(Hash hash);

// Hash(data)
Bytes digest(Hash hash, const Bytes& data);

// HMAC-Hash(key, data)
Bytes hmac(Hash hash, const Bytes& key, const Bytes& data);

// HKDF-Extract (RFC 5869 §2.2): PRK = HMAC-Hash(salt, IKM)
// An empty salt is replaced by HashLen zero bytes, as the RFC requires.
Bytes hkdf_extract(Hash hash, const Bytes& salt, const Bytes& ikm);

// HKDF-Expand (RFC 5869 §2.3): OKM = first `length` bytes of T(1) || T(2) || ...
Bytes hkdf_expand(Hash hash, const Bytes& prk, const Bytes& info, size_t length);

// Full HKDF: Expand(Extract(salt, IKM), info, length)
Bytes hkdf(Hash hash, const Bytes& salt, const Bytes& ikm,
           const Bytes& info, size_t length);

// Constant-time equality of two byte strings (length is not secret)
bool constant_time_equal(const Bytes& a, const Bytes& b);

// Cryptographically secure random bytes (OpenSSL RAND_bytes)
Bytes random_bytes(size_t length);

// Overwrite a buffer with zeros in a way the optimizer cannot remove
void secure_wipe(Bytes& buf);

// Convert a string to its raw bytes
Bytes to_bytes(const std::string& s);

// Append len(field) || field, where len is an 8-byte little-endian length
// (RFC 9383 §3 notation). Used for both the PBKDF input and the transcript.
void append_length_prefixed(Bytes& out, const Bytes& field);

} // namespace spake2plus::crypto
