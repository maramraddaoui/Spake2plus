// Elliptic-curve group operations
#include "test_framework.hpp"
#include "crypto/ecc.hpp"
#include <stdexcept>

using namespace spake2plus;
using spake2plus::crypto::ecc::Group;
using test::fromHex;

static Bytes scalar(const Group& g, uint8_t value) {
    Bytes s(g.scalarSize(), 0);
    s.back() = value;
    return s;
}

static void checkGroup(Curve curve, size_t scalarSize) {
    Group g(curve);
    CHECK(g.scalarSize() == scalarSize);
    CHECK(g.pointSize() == 1 + 2 * scalarSize);

    // M and N are valid, distinct points
    CHECK(g.isValidShare(g.M()));
    CHECK(g.isValidShare(g.N()));
    CHECK(g.M() != g.N());

    // Scalar multiplication is consistent with addition: 2P + 3P = 5P
    const Bytes P  = g.mulGenerator(scalar(g, 1));
    const Bytes P2 = g.mulGenerator(scalar(g, 2));
    const Bytes P3 = g.mulGenerator(scalar(g, 3));
    const Bytes P5 = g.mulGenerator(scalar(g, 5));
    CHECK(g.isValidShare(P));
    CHECK_BYTES(g.add(P2, P3), P5);
    CHECK_BYTES(g.sub(P5, P3), P2);
    CHECK_BYTES(g.mul(scalar(g, 5), P), P5);
    CHECK_BYTES(g.add(P, P), P2);

    // A - A is the identity, which is never a valid share
    const Bytes I = g.sub(P5, P5);
    CHECK(g.isIdentity(I));
    CHECK(!g.isValidShare(I));
    CHECK_BYTES(g.add(P, I), P);
    CHECK(g.isIdentity(g.mulGenerator(scalar(g, 0))));
}

TEST_CASE(p256_group_arithmetic) { checkGroup(Curve::P256, 32); }
TEST_CASE(p384_group_arithmetic) { checkGroup(Curve::P384, 48); }

TEST_CASE(m_and_n_match_rfc9383_uncompressed) {
    // Uncompressed forms of the RFC 9383 §4 P-256 points, as they appear in the
    // Appendix C transcripts
    Group g(Curve::P256);
    CHECK_BYTES(g.M(), fromHex("04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f"
                               "5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20"));
    CHECK_BYTES(g.N(), fromHex("04d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49"
                               "07d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7"));
}

TEST_CASE(share_validation_rejects_malformed_points) {
    Group g(Curve::P256);
    const Bytes P = g.mulGenerator(scalar(g, 7));
    CHECK(g.isValidShare(P));

    CHECK(!g.isValidShare({}));
    CHECK(!g.isValidShare({0x00}));                             // identity
    CHECK(!g.isValidShare(Bytes(P.begin(), P.end() - 1)));      // truncated

    Bytes compressed(P.begin(), P.begin() + 33);                // compressed form
    compressed[0] = static_cast<uint8_t>(0x02 | (P.back() & 1));
    CHECK(!g.isValidShare(compressed));

    Bytes offCurve = P;                                          // y changed
    offCurve.back() ^= 0x01;
    CHECK(!g.isValidShare(offCurve));

    // A valid P-384 point is not a valid P-256 share
    Group g384(Curve::P384);
    CHECK(!g.isValidShare(g384.mulGenerator(scalar(g384, 7))));
}

TEST_CASE(operations_reject_invalid_encodings) {
    Group g(Curve::P256);
    const Bytes P = g.mulGenerator(scalar(g, 1));
    Bytes bad = P;
    bad.back() ^= 0x01;
    CHECK_THROWS(g.mul(scalar(g, 2), bad), std::invalid_argument);
    CHECK_THROWS(g.add(P, bad), std::invalid_argument);
    CHECK_THROWS(g.sub(bad, P), std::invalid_argument);
}

TEST_CASE(random_scalars_are_fixed_width_and_unique) {
    for (Curve c : {Curve::P256, Curve::P384}) {
        Group g(c);
        Bytes s1 = g.randomScalar();
        Bytes s2 = g.randomScalar();
        CHECK(s1.size() == g.scalarSize());
        CHECK(s2.size() == g.scalarSize());
        CHECK(s1 != s2);
        CHECK_BYTES(g.reduceScalar(s1), s1);   // already in [1, p-1]
    }
}

TEST_CASE(reduce_scalar_reduces_mod_order) {
    Group g(Curve::P256);
    // P-256 group order p
    const Bytes order = fromHex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    CHECK(g.isIdentity(g.mulGenerator(order)));
    CHECK_BYTES(g.reduceScalar(order), Bytes(32, 0));

    Bytes orderPlusOne = order;
    orderPlusOne.back() += 1;
    CHECK_BYTES(g.reduceScalar(orderPlusOne), scalar(g, 1));

    // Wide (40-byte) inputs, as produced by the PBKDF, reduce to 32 bytes
    Bytes wide(40, 0xff);
    Bytes r = g.reduceScalar(wide);
    CHECK(r.size() == 32);
    CHECK_BYTES(g.reduceScalar(r), r);
}

TEST_MAIN("Elliptic-curve tests")
