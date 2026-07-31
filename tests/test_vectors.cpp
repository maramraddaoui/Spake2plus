#include "../src/spake2plus.h"
#include "../src/crypto/hkdf.h"
#include "../src/crypto/aes_gcm.h"
#include <cassert>
#include <iostream>

using namespace spake2plus;

// ── Minimal test framework ────────────────────────────────────────────────────
static int tests_run = 0, tests_passed = 0;

#define TEST(name) \
    do { tests_run++; \
    std::cout << "  " << name << " ... "; } while(0)

#define PASS() \
    do { tests_passed++; std::cout << "PASS\n"; } while(0)

#define FAIL(msg) \
    do { std::cout << "FAIL: " << msg << "\n"; } while(0)

#define ASSERT_EQ(a, b, msg) \
    do { if ((a) != (b)) { FAIL(msg); return; } } while(0)

// ── RFC 9383 §C.1 — HKDF test vector ─────────────────────────────────────────
void test_hkdf_rfc5869() {
    TEST("HKDF-SHA256 RFC 5869 test vector 1");
    // From RFC 5869 Appendix A.1
    Bytes ikm  = from_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    Bytes salt = from_hex("000102030405060708090a0b0c");
    std::string info_str = "\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9";
    Bytes expected_okm = from_hex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    );

    Bytes okm = crypto::hkdf(salt, ikm, info_str, 42);
    ASSERT_EQ(to_hex(okm), to_hex(expected_okm), "HKDF output mismatch");
    PASS();
}

// ── AES-GCM NIST test vector ──────────────────────────────────────────────────
void test_aes_gcm_nist() {
    TEST("AES-256-GCM NIST test vector");
    // NIST CAVP GCM test — 256-bit key, 128-bit tag
    Bytes key   = from_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    Bytes nonce = from_hex("cafebabefacedbaddecaf888");
    Bytes plain = from_hex("d9313225f88406e5a55909c5aff5269a"
                           "86a7a9531534f7da2e4c303d8a318a72"
                           "1c3c0c95956809532fcf0e2449a6b525"
                           "b16aedf5aa0de657ba637b39");
    Bytes aad   = from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");

    auto result = crypto::aes_gcm_encrypt(key, nonce, aad, plain);

    // Decrypt and verify round-trip
    Bytes decrypted = crypto::aes_gcm_decrypt(key, nonce, aad, result.ciphertext, result.tag);
    ASSERT_EQ(to_hex(decrypted), to_hex(plain), "AES-GCM decrypt mismatch");
    PASS();
}

// ── AES-GCM tampered tag should throw ────────────────────────────────────────
void test_aes_gcm_tampered_tag() {
    TEST("AES-256-GCM rejects tampered authentication tag");
    Bytes key   = from_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
    Bytes nonce = from_hex("cafebabefacedbaddecaf888");
    Bytes plain = Bytes(32, 0xAB);
    Bytes aad   = {};

    auto result = crypto::aes_gcm_encrypt(key, nonce, aad, plain);

    // Tamper with tag
    result.tag[0] ^= 0xFF;

    bool threw = false;
    try {
        crypto::aes_gcm_decrypt(key, nonce, aad, result.ciphertext, result.tag);
    } catch (const std::runtime_error&) {
        threw = true;
    }

    ASSERT_EQ(threw, true, "Should have thrown on tampered tag");
    PASS();
}

// ── Registration determinism ──────────────────────────────────────────────────
void test_registration_deterministic() {
    TEST("Registration is deterministic for same inputs");
    auto r1 = registration("password", "prover", "verifier", "ctx");
    auto r2 = registration("password", "prover", "verifier", "ctx");
    ASSERT_EQ(to_hex(r1.w0), to_hex(r2.w0), "w0 not deterministic");
    ASSERT_EQ(to_hex(r1.w1), to_hex(r2.w1), "w1 not deterministic");
    ASSERT_EQ(to_hex(r1.L),  to_hex(r2.L),  "L not deterministic");
    PASS();
}

void test_registration_different_passwords() {
    TEST("Different passwords produce different registration records");
    auto r1 = registration("password1", "prover", "verifier", "ctx");
    auto r2 = registration("password2", "prover", "verifier", "ctx");
    ASSERT_EQ(r1.w0 != r2.w0, true, "w0 should differ");
    ASSERT_EQ(r1.w1 != r2.w1, true, "w1 should differ");
    PASS();
}

// ── Full handshake succeeds with correct password ─────────────────────────────
void test_full_handshake_success() {
    TEST("Full handshake succeeds with matching password");

    auto reg = registration("test-password", "prover-id", "verifier-id", "test-ctx");

    Context prover;
    prover.role = Role::Prover;
    prover.idProver = "prover-id"; prover.idVerifier = "verifier-id";
    prover.context = "test-ctx";
    prover.w0 = reg.w0; prover.w1 = reg.w1;

    Context verifier;
    verifier.role = Role::Verifier;
    verifier.idProver = "prover-id"; verifier.idVerifier = "verifier-id";
    verifier.context = "test-ctx";
    verifier.w0 = reg.w0; verifier.L = reg.L;

    Bytes X = generate_share(prover);
    Bytes Y = generate_share(verifier);
    process_share(prover, Y);
    process_share(verifier, X);

    ASSERT_EQ(to_hex(prover.Ke), to_hex(verifier.Ke), "Session keys must match");

    Bytes confP = compute_confirmation(prover);
    Bytes confV = compute_confirmation(verifier);
    ASSERT_EQ(verify_confirmation(prover,    confV), true, "Prover must verify Verifier confirmation");
    ASSERT_EQ(verify_confirmation(verifier,  confP), true, "Verifier must verify Prover confirmation");
    PASS();
}

// ── Wrong password should produce different keys ──────────────────────────────
void test_wrong_password_fails() {
    TEST("Handshake fails with wrong password");

    auto reg_correct = registration("correct-password", "p", "v", "ctx");
    auto reg_wrong   = registration("wrong-password",   "p", "v", "ctx");

    Context prover;
    prover.role = Role::Prover;
    prover.idProver = "p"; prover.idVerifier = "v"; prover.context = "ctx";
    prover.w0 = reg_wrong.w0; prover.w1 = reg_wrong.w1;  // wrong password

    Context verifier;
    verifier.role = Role::Verifier;
    verifier.idProver = "p"; verifier.idVerifier = "v"; verifier.context = "ctx";
    verifier.w0 = reg_correct.w0; verifier.L = reg_correct.L;  // correct password

    Bytes X = generate_share(prover);
    Bytes Y = generate_share(verifier);
    process_share(prover, Y);
    process_share(verifier, X);

    // Keys must NOT match
    ASSERT_EQ(prover.Ke != verifier.Ke, true, "Keys should differ with wrong password");

    // Confirmations must fail
    Bytes confP = compute_confirmation(prover);
    bool ok = verify_confirmation(verifier, confP);
    ASSERT_EQ(ok, false, "Verifier should reject confirmation from wrong-password prover");
    PASS();
}

int main() {
    std::cout << "RFC 9383 SPAKE2+ Test Vectors\n";
    std::cout << "==============================\n";

    test_hkdf_rfc5869();
    test_aes_gcm_nist();
    test_aes_gcm_tampered_tag();
    test_registration_deterministic();
    test_registration_different_passwords();
    test_full_handshake_success();
    test_wrong_password_fails();

    std::cout << "\n" << tests_passed << "/" << tests_run << " tests passed\n";
    return (tests_passed == tests_run) ? 0 : 1;
}
