#include "../src/crypto/ec_group.h"
#include "../src/crypto/hkdf.h"
#include <cassert>
#include <iostream>

using namespace spake2plus;
using namespace spake2plus::crypto;

void test_ec_points_M_N_are_valid() {
    std::cout << "  RFC 9383 M and N points are valid P-256 points ... ";
    assert(ec_point_is_valid(ec_point_M()) && "M must be a valid P-256 point");
    assert(ec_point_is_valid(ec_point_N()) && "N must be a valid P-256 point");
    assert(ec_point_M() != ec_point_N()    && "M and N must be distinct");
    std::cout << "PASS\n";
}

void test_ec_base_point_is_valid() {
    std::cout << "  P-256 base point G is valid ... ";
    assert(ec_point_is_valid(ec_base_point()));
    std::cout << "PASS\n";
}

void test_ec_scalar_multiplication_identity() {
    std::cout << "  Scalar multiplication: 1*G = G ... ";
    Bytes one(32, 0); one[31] = 1;
    Bytes result = ec_point_mul(ec_base_point(), one);
    assert(result == ec_base_point() && "1*G must equal G");
    std::cout << "PASS\n";
}

void test_random_scalars_are_unique() {
    std::cout << "  Random scalars are unique ... ";
    Bytes s1 = ec_random_scalar();
    Bytes s2 = ec_random_scalar();
    assert(s1.size() == 32 && s2.size() == 32);
    assert(s1 != s2 && "Two random scalars should not collide");
    std::cout << "PASS\n";
}

void test_hkdf_output_length() {
    std::cout << "  HKDF produces requested output length ... ";
    Bytes ikm(32, 0x42);
    for (size_t len : {16, 32, 48, 64}) {
        Bytes out = hkdf({}, ikm, "test", len);
        assert(out.size() == len);
    }
    std::cout << "PASS\n";
}

void test_hkdf_different_info_produces_different_output() {
    std::cout << "  HKDF different info strings produce different outputs ... ";
    Bytes ikm(32, 0x01);
    Bytes out1 = hkdf({}, ikm, "label-A", 32);
    Bytes out2 = hkdf({}, ikm, "label-B", 32);
    assert(out1 != out2);
    std::cout << "PASS\n";
}

int main() {
    std::cout << "Crypto Primitive Tests\n";
    std::cout << "======================\n";
    test_ec_points_M_N_are_valid();
    test_ec_base_point_is_valid();
    test_ec_scalar_multiplication_identity();
    test_random_scalars_are_unique();
    test_hkdf_output_length();
    test_hkdf_different_info_produces_different_output();
    std::cout << "\nAll crypto tests passed\n";
    return 0;
}
