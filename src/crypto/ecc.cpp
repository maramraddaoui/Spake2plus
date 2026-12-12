#include "ecc.hpp"
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <stdexcept>
#include <string>

namespace spake2plus::crypto::ecc {

// ── RAII wrappers for OpenSSL types ───────────────────────────────────────

struct GroupDeleter { void operator()(EC_GROUP* g) const { EC_GROUP_free(g); } };
struct PointDeleter { void operator()(EC_POINT* p) const { EC_POINT_free(p); } };
struct BNDeleter    { void operator()(BIGNUM* n)   const { BN_clear_free(n); } };
struct CtxDeleter   { void operator()(BN_CTX* c)   const { BN_CTX_free(c); } };

using GroupPtr = std::unique_ptr<EC_GROUP, GroupDeleter>;
using PointPtr = std::unique_ptr<EC_POINT, PointDeleter>;
using BNPtr    = std::unique_ptr<BIGNUM,   BNDeleter>;
using CtxPtr   = std::unique_ptr<BN_CTX,   CtxDeleter>;

static void check(int ok, const char* what) {
    if (ok != 1) throw std::runtime_error(std::string("OpenSSL: ") + what + " failed");
}

template <typename T>
static T* checkPtr(T* p, const char* what) {
    if (!p) throw std::runtime_error(std::string("OpenSSL: ") + what + " failed");
    return p;
}

static Bytes fromHex(const char* hex) {
    Bytes out;
    for (const char* c = hex; c[0] && c[1]; c += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(std::string(c, 2), nullptr, 16)));
    return out;
}

// ── Constants from RFC 9383 §4 ────────────────────────────────────────────
//
// M and N are "nothing-up-my-sleeve" points derived by hashing a public seed
// (RFC 9383 Appendix B): their discrete log relative to the generator P is
// unknown, which is essential for the security proof. They are given in the
// RFC as compressed SEC1 points and are used verbatim.

static const char* M_P256 =
    "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f";
static const char* N_P256 =
    "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49";
static const char* M_P384 =
    "030ff0895ae5ebf6187080a82d82b42e2765e3b2f8749c7e05eba366434b363d3dc"
    "36f15314739074d2eb8613fceec2853";
static const char* N_P384 =
    "02c72cf2e390853a1c1c4ad816a62fd15824f56078918f43f922ca21518f9c543bb"
    "252c5490214cf9aa3f0baab4b665c10";

// ── Group implementation ──────────────────────────────────────────────────

struct Group::Impl {
    GroupPtr group;
    BNPtr    order;
    CtxPtr   ctx;

    PointPtr decode(const Bytes& bytes) const {
        PointPtr p(checkPtr(EC_POINT_new(group.get()), "EC_POINT_new"));
        if (bytes.empty() ||
            EC_POINT_oct2point(group.get(), p.get(), bytes.data(), bytes.size(), ctx.get()) != 1)
            throw std::invalid_argument("Invalid EC point encoding");
        return p;
    }

    Bytes encode(const EC_POINT* p) const {
        if (EC_POINT_is_at_infinity(group.get(), p))
            return Bytes{0x00};
        size_t len = EC_POINT_point2oct(group.get(), p, POINT_CONVERSION_UNCOMPRESSED,
                                        nullptr, 0, ctx.get());
        if (len == 0) throw std::runtime_error("OpenSSL: EC_POINT_point2oct failed");
        Bytes out(len);
        if (EC_POINT_point2oct(group.get(), p, POINT_CONVERSION_UNCOMPRESSED,
                               out.data(), out.size(), ctx.get()) != len)
            throw std::runtime_error("OpenSSL: EC_POINT_point2oct failed");
        return out;
    }

    BNPtr toBN(const Bytes& scalar) const {
        return BNPtr(checkPtr(BN_bin2bn(scalar.data(), static_cast<int>(scalar.size()), nullptr),
                              "BN_bin2bn"));
    }
};

Group::Group(Curve curve) : impl_(std::make_unique<Impl>()), curve_(curve) {
    const int nid = (curve == Curve::P256) ? NID_X9_62_prime256v1 : NID_secp384r1;
    impl_->group.reset(checkPtr(EC_GROUP_new_by_curve_name(nid), "EC_GROUP_new_by_curve_name"));
    impl_->ctx.reset(checkPtr(BN_CTX_new(), "BN_CTX_new"));
    impl_->order.reset(checkPtr(BN_new(), "BN_new"));
    check(EC_GROUP_get_order(impl_->group.get(), impl_->order.get(), impl_->ctx.get()),
          "EC_GROUP_get_order");

    scalar_size_ = static_cast<size_t>(BN_num_bytes(impl_->order.get()));
    field_size_  = (static_cast<size_t>(EC_GROUP_get_degree(impl_->group.get())) + 7) / 8;

    const bool p256 = (curve == Curve::P256);
    M_ = impl_->encode(impl_->decode(fromHex(p256 ? M_P256 : M_P384)).get());
    N_ = impl_->encode(impl_->decode(fromHex(p256 ? N_P256 : N_P384)).get());
}

Group::~Group() = default;

Bytes Group::randomScalar() const {
    BNPtr s(checkPtr(BN_new(), "BN_new"));
    do {
        check(BN_priv_rand_range(s.get(), impl_->order.get()), "BN_priv_rand_range");
    } while (BN_is_zero(s.get()));

    Bytes out(scalar_size_);
    if (BN_bn2binpad(s.get(), out.data(), static_cast<int>(out.size())) < 0)
        throw std::runtime_error("OpenSSL: BN_bn2binpad failed");
    return out;
}

Bytes Group::reduceScalar(const Bytes& value) const {
    BNPtr v = impl_->toBN(value);
    BNPtr r(checkPtr(BN_new(), "BN_new"));
    check(BN_nnmod(r.get(), v.get(), impl_->order.get(), impl_->ctx.get()), "BN_nnmod");

    Bytes out(scalar_size_);
    if (BN_bn2binpad(r.get(), out.data(), static_cast<int>(out.size())) < 0)
        throw std::runtime_error("OpenSSL: BN_bn2binpad failed");
    return out;
}

Bytes Group::mulGenerator(const Bytes& scalar) const {
    BNPtr s = impl_->toBN(scalar);
    PointPtr r(checkPtr(EC_POINT_new(impl_->group.get()), "EC_POINT_new"));
    check(EC_POINT_mul(impl_->group.get(), r.get(), s.get(), nullptr, nullptr, impl_->ctx.get()),
          "EC_POINT_mul");
    return impl_->encode(r.get());
}

Bytes Group::mul(const Bytes& scalar, const Bytes& point) const {
    PointPtr p = impl_->decode(point);
    BNPtr s = impl_->toBN(scalar);
    PointPtr r(checkPtr(EC_POINT_new(impl_->group.get()), "EC_POINT_new"));
    check(EC_POINT_mul(impl_->group.get(), r.get(), nullptr, p.get(), s.get(), impl_->ctx.get()),
          "EC_POINT_mul");
    return impl_->encode(r.get());
}

Bytes Group::add(const Bytes& a, const Bytes& b) const {
    PointPtr pa = impl_->decode(a);
    PointPtr pb = impl_->decode(b);
    PointPtr r(checkPtr(EC_POINT_new(impl_->group.get()), "EC_POINT_new"));
    check(EC_POINT_add(impl_->group.get(), r.get(), pa.get(), pb.get(), impl_->ctx.get()),
          "EC_POINT_add");
    return impl_->encode(r.get());
}

Bytes Group::sub(const Bytes& a, const Bytes& b) const {
    PointPtr pa = impl_->decode(a);
    PointPtr pb = impl_->decode(b);
    check(EC_POINT_invert(impl_->group.get(), pb.get(), impl_->ctx.get()), "EC_POINT_invert");
    PointPtr r(checkPtr(EC_POINT_new(impl_->group.get()), "EC_POINT_new"));
    check(EC_POINT_add(impl_->group.get(), r.get(), pa.get(), pb.get(), impl_->ctx.get()),
          "EC_POINT_add");
    return impl_->encode(r.get());
}

bool Group::isIdentity(const Bytes& point) const {
    return point.size() == 1 && point[0] == 0x00;
}

bool Group::isValidShare(const Bytes& point) const {
    if (point.size() != pointSize() || point[0] != 0x04)
        return false;
    try {
        PointPtr p = impl_->decode(point);   // oct2point rejects points not on the curve
        return EC_POINT_is_at_infinity(impl_->group.get(), p.get()) == 0 &&
               EC_POINT_is_on_curve(impl_->group.get(), p.get(), impl_->ctx.get()) == 1;
    } catch (const std::invalid_argument&) {
        return false;
    }
}

} // namespace spake2plus::crypto::ecc
