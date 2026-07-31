#include "ecc.hpp"
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>
#include <stdexcept>

namespace spake2plus::crypto::ecc {

static int curveNID(Curve curve) {
    return (curve == Curve::P256) ? NID_X9_62_prime256v1 : NID_secp384r1;
}

// RAII wrappers for OpenSSL types
struct ECGroup { EC_GROUP* g; ECGroup(int nid) : g(EC_GROUP_new_by_curve_name(nid)) {} ~ECGroup(){ EC_GROUP_free(g); } };
struct ECPoint { EC_POINT* p; EC_POINT* ctx; ECPoint(const EC_GROUP* g) : p(EC_POINT_new(g)), ctx(nullptr) {} ~ECPoint(){ EC_POINT_free(p); } };
struct BNCtx  { BN_CTX* ctx; BNCtx() : ctx(BN_CTX_new()) {} ~BNCtx(){ BN_CTX_free(ctx); } };
struct BigNum  { BIGNUM* n;  BigNum() : n(BN_new()) {} ~BigNum(){ BN_free(n); } };

static std::vector<uint8_t> pointToBytes(const EC_GROUP* group, const EC_POINT* point) {
    BNCtx bnctx;
    size_t len = EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED, nullptr, 0, bnctx.ctx);
    std::vector<uint8_t> out(len);
    EC_POINT_point2oct(group, point, POINT_CONVERSION_COMPRESSED, out.data(), len, bnctx.ctx);
    return out;
}

static EC_POINT* bytesToPoint(const EC_GROUP* group, const std::vector<uint8_t>& bytes, BN_CTX* ctx) {
    EC_POINT* p = EC_POINT_new(group);
    if (!EC_POINT_oct2point(group, p, bytes.data(), bytes.size(), ctx)) {
        EC_POINT_free(p);
        throw std::runtime_error("Invalid EC point encoding");
    }
    return p;
}

std::vector<uint8_t> randomScalar(Curve curve) {
    ECGroup group(curveNID(curve));
    BigNum order, scalar;
    EC_GROUP_get_order(group.g, order.n, nullptr);
    do {
        BN_rand_range(scalar.n, order.n);
    } while (BN_is_zero(scalar.n));

    std::vector<uint8_t> out(BN_num_bytes(scalar.n));
    BN_bn2bin(scalar.n, out.data());
    return out;
}

std::vector<uint8_t> scalarMult(const std::vector<uint8_t>& scalar, Curve curve) {
    ECGroup group(curveNID(curve));
    BNCtx bnctx;
    BigNum s;
    BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), s.n);

    EC_POINT* result = EC_POINT_new(group.g);
    EC_POINT_mul(group.g, result, s.n, nullptr, nullptr, bnctx.ctx);
    auto out = pointToBytes(group.g, result);
    EC_POINT_free(result);
    return out;
}

std::vector<uint8_t> scalarMult(
    const std::vector<uint8_t>& scalar,
    const std::vector<uint8_t>& point,
    Curve curve)
{
    ECGroup group(curveNID(curve));
    BNCtx bnctx;
    BigNum s;
    BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), s.n);

    EC_POINT* p = bytesToPoint(group.g, point, bnctx.ctx);
    EC_POINT* result = EC_POINT_new(group.g);
    EC_POINT_mul(group.g, result, nullptr, p, s.n, bnctx.ctx);
    auto out = pointToBytes(group.g, result);
    EC_POINT_free(p);
    EC_POINT_free(result);
    return out;
}

std::vector<uint8_t> scalarMultPoint(
    const std::vector<uint8_t>& scalar,
    const char* point_hex,
    Curve curve)
{
    ECGroup group(curveNID(curve));
    BNCtx bnctx;
    BigNum s;
    BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), s.n);

    EC_POINT* p = EC_POINT_new(group.g);
    EC_POINT_hex2point(group.g, point_hex, p, bnctx.ctx);
    EC_POINT* result = EC_POINT_new(group.g);
    EC_POINT_mul(group.g, result, nullptr, p, s.n, bnctx.ctx);
    auto out = pointToBytes(group.g, result);
    EC_POINT_free(p);
    EC_POINT_free(result);
    return out;
}

std::vector<uint8_t> pointAdd(
    const std::vector<uint8_t>& A,
    const std::vector<uint8_t>& B,
    Curve curve)
{
    ECGroup group(curveNID(curve));
    BNCtx bnctx;
    EC_POINT* pA = bytesToPoint(group.g, A, bnctx.ctx);
    EC_POINT* pB = bytesToPoint(group.g, B, bnctx.ctx);
    EC_POINT* result = EC_POINT_new(group.g);
    EC_POINT_add(group.g, result, pA, pB, bnctx.ctx);
    auto out = pointToBytes(group.g, result);
    EC_POINT_free(pA); EC_POINT_free(pB); EC_POINT_free(result);
    return out;
}

std::vector<uint8_t> pointSub(
    const std::vector<uint8_t>& A,
    const std::vector<uint8_t>& B,
    Curve curve)
{
    ECGroup group(curveNID(curve));
    BNCtx bnctx;
    EC_POINT* pB = bytesToPoint(group.g, B, bnctx.ctx);
    // Negate B: (x, y) -> (x, -y mod p)
    EC_POINT_invert(group.g, pB, bnctx.ctx);
    EC_POINT* pA = bytesToPoint(group.g, A, bnctx.ctx);
    EC_POINT* result = EC_POINT_new(group.g);
    EC_POINT_add(group.g, result, pA, pB, bnctx.ctx);
    auto out = pointToBytes(group.g, result);
    EC_POINT_free(pA); EC_POINT_free(pB); EC_POINT_free(result);
    return out;
}

bool isValidPoint(const std::vector<uint8_t>& point, Curve curve) {
    ECGroup group(curveNID(curve));
    BNCtx bnctx;
    try {
        EC_POINT* p = bytesToPoint(group.g, point, bnctx.ctx);
        bool valid = EC_POINT_is_on_curve(group.g, p, bnctx.ctx) == 1;
        EC_POINT_free(p);
        return valid;
    } catch (...) { return false; }
}

} // namespace spake2plus::crypto::ecc
