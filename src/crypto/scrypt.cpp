#include "scrypt.hpp"
#include <openssl/evp.h>
#include <stdexcept>

namespace spake2plus::crypto {

Bytes scrypt(const Bytes& password, const Bytes& salt,
             uint64_t N, uint64_t r, uint64_t p, size_t length)
{
    // OpenSSL's default memory cap (32 MiB) is just below what the RFC 9383
    // recommended parameters (N=32768, r=8) need, so size the cap explicitly:
    // 128*r*(N+2) bytes for V plus 128*r*p bytes for B, with headroom.
    const uint64_t maxmem = 128 * r * (N + 2) + 128 * r * p + (1u << 20);

    Bytes out(length);
    if (EVP_PBE_scrypt(reinterpret_cast<const char*>(password.data()), password.size(),
                       salt.data(), salt.size(),
                       N, r, p, maxmem,
                       out.data(), out.size()) != 1)
        throw std::runtime_error("scrypt failed (invalid parameters or out of memory)");
    return out;
}

} // namespace spake2plus::crypto
