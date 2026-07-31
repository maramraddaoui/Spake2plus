#pragma once
#include <vector>
#include <cstdint>
#include <string>
#include "../spake2plus.hpp"

namespace spake2plus::crypto::ecc {

// Generate a random scalar in [1, n-1] for the given curve
std::vector<uint8_t> randomScalar(Curve curve);

// scalar * G  (base point multiplication)
std::vector<uint8_t> scalarMult(
    const std::vector<uint8_t>& scalar,
    Curve curve);

// scalar * point  (arbitrary point multiplication)
std::vector<uint8_t> scalarMult(
    const std::vector<uint8_t>& scalar,
    const std::vector<uint8_t>& point,
    Curve curve);

// scalar * point  where point is given as compressed hex string
std::vector<uint8_t> scalarMultPoint(
    const std::vector<uint8_t>& scalar,
    const char* point_hex,
    Curve curve);

// point addition: A + B
std::vector<uint8_t> pointAdd(
    const std::vector<uint8_t>& A,
    const std::vector<uint8_t>& B,
    Curve curve);

// point subtraction: A - B  (i.e. A + (-B))
std::vector<uint8_t> pointSub(
    const std::vector<uint8_t>& A,
    const std::vector<uint8_t>& B,
    Curve curve);

// Validate that a byte sequence is a valid point on the curve
bool isValidPoint(const std::vector<uint8_t>& point, Curve curve);

} // namespace spake2plus::crypto::ecc
