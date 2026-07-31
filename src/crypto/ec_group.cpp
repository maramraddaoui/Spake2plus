#include "ec_group.h"
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/rand.h>
#include <stdexcept>
#include <memory>

namespace spake2plus::crypto {

// RAII wrappers for OpenSSL objects
using EC_GROUP_ptr = std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)>;
using EC_POINT_ptr = std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)>;
using BIGNUM_ptr   = std::unique_ptr<BIGNUM,   decltype(&BN_free)>;
using BN_CTX_ptr   = std::unique_ptr<BN_CTX,   decltype(&BN_CTX_free)>;

static EC_GROUP_ptr get_group() {
    EC_GROUP* g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    if (!g) throw std::runtime_error("Failed to get P-256 group");
    return {g, EC_GROUP_free};
}

Bytes ec_random_scalar() {
    auto group = get_group();
    BIGNUM_ptr order(BN_new(), BN_free);
    EC_GROUP_get_order(group.get(), order.get(), nullptr);

    BIGNUM_ptr scalar(BN_new(), BN_free);
    // Sample random scalar in [1, n-1]
    do {
        if (BN_rand_range(scalar.get(), order.get()) != 1)
            throw std::runtime_error("BN_rand_range failed");
    } while (BN_is_zero(scalar.get()));

    Bytes result(32, 0);
    BN_bn2binpad(scalar.get(), result.data(), 32);
    return result;
}

Bytes ec_point_mul(const Bytes& point, const Bytes& scalar) {
    auto group = get_group();
    BN_CTX_ptr ctx(BN_CTX_new(), BN_CTX_free);

    EC_POINT_ptr pt(EC_POINT_new(group.get()), EC_POINT_free);
    if (EC_POINT_oct2point(group.get(), pt.get(),
                           point.data(), point.size(), ctx.get()) != 1)
        throw std::runtime_error("Invalid EC point in ec_point_mul");

    BIGNUM_ptr s(BN_bin2bn(scalar.data(), (int)scalar.size(), nullptr), BN_free);
    EC_POINT_ptr result(EC_POINT_new(group.get()), EC_POINT_free);

    if (EC_POINT_mul(group.get(), result.get(), nullptr,
                     pt.get(), s.get(), ctx.get()) != 1)
        throw std::runtime_error("EC point multiplication failed");

    Bytes out(65);
    EC_POINT_point2oct(group.get(), result.get(),
                       POINT_CONVERSION_UNCOMPRESSED,
                       out.data(), out.size(), ctx.get());
    return out;
}

Bytes ec_point_add(const Bytes& point_a, const Bytes& point_b) {
    auto group = get_group();
    BN_CTX_ptr ctx(BN_CTX_new(), BN_CTX_free);

    EC_POINT_ptr a(EC_POINT_new(group.get()), EC_POINT_free);
    EC_POINT_ptr b(EC_POINT_new(group.get()), EC_POINT_free);
    EC_POINT_ptr result(EC_POINT_new(group.get()), EC_POINT_free);

    if (EC_POINT_oct2point(group.get(), a.get(),
                           point_a.data(), point_a.size(), ctx.get()) != 1 ||
        EC_POINT_oct2point(group.get(), b.get(),
                           point_b.data(), point_b.size(), ctx.get()) != 1)
        throw std::runtime_error("Invalid EC point in ec_point_add");

    if (EC_POINT_add(group.get(), result.get(),
                     a.get(), b.get(), ctx.get()) != 1)
        throw std::runtime_error("EC point addition failed");

    Bytes out(65);
    EC_POINT_point2oct(group.get(), result.get(),
                       POINT_CONVERSION_UNCOMPRESSED,
                       out.data(), out.size(), ctx.get());
    return out;
}

Bytes ec_base_point() {
    auto group = get_group();
    BN_CTX_ptr ctx(BN_CTX_new(), BN_CTX_free);
    const EC_POINT* G = EC_GROUP_get0_generator(group.get());
    Bytes out(65);
    EC_POINT_point2oct(group.get(), G,
                       POINT_CONVERSION_UNCOMPRESSED,
                       out.data(), out.size(), ctx.get());
    return out;
}

// RFC 9383 Appendix B — M and N for P256-SHA256-HKDF-HMAC
// Source: https://www.rfc-editor.org/rfc/rfc9383#appendix-B
Bytes ec_point_M() {
    // M = 04 || x || y  (uncompressed, from RFC 9383 Appendix B)
    const char* hex =
        "04"
        "886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
        "5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20";
    Bytes out(65);
    for (size_t i = 0; i < 65; i++) {
        unsigned int byte;
        sscanf(hex + 2 + i * 2, "%02x", &byte);
        out[i] = static_cast<uint8_t>(byte);
    }
    return out;
}

Bytes ec_point_N() {
    // N = 04 || x || y  (uncompressed, from RFC 9383 Appendix B)
    const char* hex =
        "04"
        "d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"
        "07d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1cf16ad8ee";
    Bytes out(65);
    for (size_t i = 0; i < 65; i++) {
        unsigned int byte;
        sscanf(hex + 2 + i * 2, "%02x", &byte);
        out[i] = static_cast<uint8_t>(byte);
    }
    return out;
}

bool ec_point_is_valid(const Bytes& point) {
    auto group = get_group();
    BN_CTX_ptr ctx(BN_CTX_new(), BN_CTX_free);
    EC_POINT_ptr pt(EC_POINT_new(group.get()), EC_POINT_free);
    if (EC_POINT_oct2point(group.get(), pt.get(),
                           point.data(), point.size(), ctx.get()) != 1)
        return false;
    return EC_POINT_is_on_curve(group.get(), pt.get(), ctx.get()) == 1;
}

} // namespace spake2plus::crypto
