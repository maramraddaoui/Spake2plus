// Hash, HMAC and HKDF — RFC 5869 Appendix A test vectors (SHA-256)
#include "test_framework.hpp"
#include "crypto/hkdf.hpp"
#include <stdexcept>

using namespace spake2plus;
using namespace spake2plus::crypto;
using test::fromHex;

TEST_CASE(hkdf_rfc5869_test_case_1) {
    auto ikm  = fromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    auto salt = fromHex("000102030405060708090a0b0c");
    auto info = fromHex("f0f1f2f3f4f5f6f7f8f9");

    auto prk = hkdf_extract(Hash::SHA256, salt, ikm);
    CHECK_BYTES(prk, fromHex("077709362c2e32df0ddc3f0dc47bba63"
                             "90b6c73bb50f9c3122ec844ad7c2b3e5"));
    CHECK_BYTES(hkdf_expand(Hash::SHA256, prk, info, 42),
                fromHex("3cb25f25faacd57a90434f64d0362f2a"
                        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                        "34007208d5b887185865"));
}

TEST_CASE(hkdf_rfc5869_test_case_2) {
    auto ikm  = fromHex("000102030405060708090a0b0c0d0e0f"
                        "101112131415161718191a1b1c1d1e1f"
                        "202122232425262728292a2b2c2d2e2f"
                        "303132333435363738393a3b3c3d3e3f"
                        "404142434445464748494a4b4c4d4e4f");
    auto salt = fromHex("606162636465666768696a6b6c6d6e6f"
                        "707172737475767778797a7b7c7d7e7f"
                        "808182838485868788898a8b8c8d8e8f"
                        "909192939495969798999a9b9c9d9e9f"
                        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    auto info = fromHex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
                        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
                        "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
                        "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

    CHECK_BYTES(hkdf_extract(Hash::SHA256, salt, ikm),
                fromHex("06a6b88c5853361a06104c9ceb35b45c"
                        "ef760014904671014a193f40c15fc244"));
    CHECK_BYTES(hkdf(Hash::SHA256, salt, ikm, info, 82),
                fromHex("b11e398dc80327a1c8e7f78c596a4934"
                        "4f012eda2d4efad8a050cc4c19afa97c"
                        "59045a99cac7827271cb41c65e590e09"
                        "da3275600c2f09b8367793a9aca3db71"
                        "cc30c58179ec3e87c14c01d5c1f3434f"
                        "1d87"));
}

TEST_CASE(hkdf_rfc5869_test_case_3_empty_salt_and_info) {
    auto ikm = fromHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");

    CHECK_BYTES(hkdf_extract(Hash::SHA256, {}, ikm),
                fromHex("19ef24a32c717b167f33a91d6f648bdf"
                        "96596776afdb6377ac434c1c293ccb04"));
    CHECK_BYTES(hkdf(Hash::SHA256, {}, ikm, {}, 42),
                fromHex("8da4e775a563c18f715f802a063c5a31"
                        "b8a11f5c5ee1879ec3454e5f3c738d2d"
                        "9d201395faa4b61a96c8"));
}

TEST_CASE(hkdf_output_length_and_limits) {
    Bytes ikm(32, 0x42);
    for (size_t len : {1, 16, 32, 33, 64, 100})
        CHECK(hkdf(Hash::SHA256, {}, ikm, {}, len).size() == len);
    CHECK(hkdf(Hash::SHA512, {}, ikm, {}, 255 * 64).size() == 255 * 64);
    CHECK_THROWS(hkdf(Hash::SHA256, {}, ikm, {}, 255 * 32 + 1), std::invalid_argument);
}

TEST_CASE(hkdf_different_info_produces_different_output) {
    Bytes ikm(32, 0x01);
    CHECK(hkdf(Hash::SHA256, {}, ikm, to_bytes("label-A"), 32) !=
          hkdf(Hash::SHA256, {}, ikm, to_bytes("label-B"), 32));
}

TEST_CASE(digest_known_answers) {
    // FIPS 180-2 "abc" examples
    CHECK_BYTES(digest(Hash::SHA256, to_bytes("abc")),
                fromHex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_BYTES(digest(Hash::SHA512, to_bytes("abc")),
                fromHex("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"));
    CHECK(hash_length(Hash::SHA256) == 32);
    CHECK(hash_length(Hash::SHA512) == 64);
}

TEST_CASE(constant_time_equal_behaviour) {
    CHECK(constant_time_equal({}, {}));
    CHECK(constant_time_equal({1, 2, 3}, {1, 2, 3}));
    CHECK(!constant_time_equal({1, 2, 3}, {1, 2, 4}));
    CHECK(!constant_time_equal({1, 2, 3}, {1, 2}));
}

TEST_CASE(length_prefix_is_8_byte_little_endian) {
    Bytes out;
    append_length_prefixed(out, to_bytes("client"));
    CHECK_BYTES(out, fromHex("0600000000000000" "636c69656e74"));

    Bytes empty;
    append_length_prefixed(empty, {});
    CHECK_BYTES(empty, fromHex("0000000000000000"));
}

TEST_CASE(random_bytes_are_fresh) {
    auto a = random_bytes(32);
    auto b = random_bytes(32);
    CHECK(a.size() == 32);
    CHECK(a != b);
}

TEST_MAIN("Hash / HMAC / HKDF tests")
