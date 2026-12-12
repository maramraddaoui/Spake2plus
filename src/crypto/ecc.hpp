#pragma once
#include <cstddef>
#include <memory>
#include "types.hpp"

namespace spake2plus::crypto::ecc {

// Elliptic-curve group for one of the supported curves.
//
// Points are exchanged as SEC1 uncompressed encodings (0x04 || x || y), which is
// the encoding RFC 9383 uses in its transcript and test vectors. Scalars are
// fixed-width big-endian integers of scalarSize() bytes.
//
// The identity element is encoded as the single byte 0x00 (SEC1). It can appear
// as an intermediate result but is never accepted from a peer (see isValidShare).
class Group {
public:
    explicit Group(Curve curve);
    ~Group();
    Group(const Group&) = delete;
    Group& operator=(const Group&) = delete;

    Curve curve() const { return curve_; }

    // Byte length of a scalar (size of the group order p)
    size_t scalarSize() const { return scalar_size_; }

    // Byte length of an uncompressed point
    size_t pointSize() const { return 1 + 2 * field_size_; }

    // Uniformly random scalar in [1, p-1]
    Bytes randomScalar() const;

    // Interpret bytes as a big-endian integer and reduce it modulo the group order
    Bytes reduceScalar(const Bytes& value) const;

    // scalar * P  (P = curve generator)
    Bytes mulGenerator(const Bytes& scalar) const;

    // scalar * point
    Bytes mul(const Bytes& scalar, const Bytes& point) const;

    // A + B
    Bytes add(const Bytes& a, const Bytes& b) const;

    // A - B
    Bytes sub(const Bytes& a, const Bytes& b) const;

    // True if `point` is the encoding of the identity element
    bool isIdentity(const Bytes& point) const;

    // Validate a public value received from a peer: it must be an uncompressed
    // point that lies on the curve and is not the identity. The supported curves
    // have cofactor h = 1, so every such point is in the prime-order subgroup.
    bool isValidShare(const Bytes& point) const;

    // RFC 9383 §4 constants M and N, uncompressed
    const Bytes& M() const { return M_; }
    const Bytes& N() const { return N_; }

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    Curve curve_;
    size_t scalar_size_ = 0;
    size_t field_size_ = 0;
    Bytes M_, N_;
};

} // namespace spake2plus::crypto::ecc
