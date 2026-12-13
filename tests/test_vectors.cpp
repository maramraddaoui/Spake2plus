// RFC 9383 Appendix C — every intermediate value of the protocol is checked
// against the official test vectors for each supported ciphersuite.
#include "test_framework.hpp"
#include "rfc9383_vectors.hpp"
#include "spake2plus_detail.hpp"
#include "crypto/ecc.hpp"

using namespace spake2plus;
using test::fromHex;

static void checkVector(const rfc9383::Vector& tv) {
    crypto::ecc::Group group(tv.curve);

    Context ctx;
    ctx.curve      = tv.curve;
    ctx.hash       = tv.hash;
    ctx.context    = tv.context;
    ctx.idProver   = tv.idProver;
    ctx.idVerifier = tv.idVerifier;

    const Bytes w0 = fromHex(tv.w0);
    const Bytes w1 = fromHex(tv.w1);
    const Bytes x  = fromHex(tv.x);
    const Bytes y  = fromHex(tv.y);

    // Registration
    auto record = computeVerifierRecord({w0, w1}, tv.curve);
    CHECK_BYTES(record.w0, w0);
    CHECK_BYTES(record.L, fromHex(tv.L));

    // Shares
    const Bytes X = detail::computeShareP(group, w0, x);
    const Bytes Y = detail::computeShareV(group, w0, y);
    CHECK_BYTES(X, fromHex(tv.shareP));
    CHECK_BYTES(Y, fromHex(tv.shareV));

    // Shared values — both sides must agree with the RFC
    auto prover   = detail::proverFinish(group, w0, w1, x, Y);
    auto verifier = detail::verifierFinish(group, w0, record.L, y, X);
    CHECK_BYTES(prover.Z,   fromHex(tv.Z));
    CHECK_BYTES(prover.V,   fromHex(tv.V));
    CHECK_BYTES(verifier.Z, fromHex(tv.Z));
    CHECK_BYTES(verifier.V, fromHex(tv.V));

    // Transcript and key schedule
    const Bytes TT = detail::computeTranscript(ctx, group, X, Y, prover.Z, prover.V, w0);
    CHECK_BYTES(TT, fromHex(tv.TT));

    auto ks = detail::computeKeySchedule(tv.hash, TT);
    CHECK_BYTES(ks.K_main,     fromHex(tv.K_main));
    CHECK_BYTES(ks.K_confirmP, fromHex(tv.K_confirmP));
    CHECK_BYTES(ks.K_confirmV, fromHex(tv.K_confirmV));
    CHECK_BYTES(ks.K_shared,   fromHex(tv.K_shared));

    // Key confirmation
    CHECK_BYTES(detail::computeConfirmation(tv.hash, ks.K_confirmP, Y), fromHex(tv.confirmP));
    CHECK_BYTES(detail::computeConfirmation(tv.hash, ks.K_confirmV, X), fromHex(tv.confirmV));
}

TEST_CASE(rfc9383_P256_SHA256) { checkVector(rfc9383::kVectors[0]); }
TEST_CASE(rfc9383_P256_SHA512) { checkVector(rfc9383::kVectors[1]); }
TEST_CASE(rfc9383_P384_SHA256) { checkVector(rfc9383::kVectors[2]); }
TEST_CASE(rfc9383_P384_SHA512) { checkVector(rfc9383::kVectors[3]); }

// The context string in the RFC vectors must be the one encoded in TT
TEST_CASE(vector_contexts_match_ciphersuites) {
    CHECK(std::string(rfc9383::kVectors[0].context).find("P256-SHA256") != std::string::npos);
    CHECK(std::string(rfc9383::kVectors[1].context).find("P256-SHA512") != std::string::npos);
    CHECK(std::string(rfc9383::kVectors[2].context).find("P384-SHA256") != std::string::npos);
    CHECK(std::string(rfc9383::kVectors[3].context).find("P384-SHA512") != std::string::npos);
}

TEST_MAIN("RFC 9383 SPAKE2+ test vectors")
