// End-to-end handshake behaviour of the Prover / Verifier API
#include "test_framework.hpp"
#include "spake2plus.hpp"
#include "spake2plus_detail.hpp"
#include "crypto/ecc.hpp"
#include "crypto/hkdf.hpp"
#include <stdexcept>

using namespace spake2plus;

// ── Helpers ────────────────────────────────────────────────────────────────

// Cheap scrypt parameters to keep the suite fast; the RFC defaults are
// exercised separately in handshake_with_default_pbkdf_parameters.
static PbkdfParams fastPbkdf() {
    PbkdfParams p;
    p.N = 1024;
    return p;
}

static Context makeContext(Curve curve = Curve::P256, Hash hash = Hash::SHA256) {
    Context ctx;
    ctx.curve      = curve;
    ctx.hash       = hash;
    ctx.context    = "spake2plus-cpp tests";
    ctx.idProver   = "prover";
    ctx.idVerifier = "verifier";
    return ctx;
}

struct Outcome {
    bool  proverOk   = false;
    bool  verifierOk = false;
    Bytes proverKey, verifierKey;
};

// Run a full handshake; the prover uses `password`, the verifier `record`
static Outcome runHandshake(const Context& proverCtx, const Context& verifierCtx,
                            const std::string& password, const VerifierRecord& record,
                            const PbkdfParams& pbkdf = fastPbkdf()) {
    Outcome out;
    Prover   prover(proverCtx);
    Verifier verifier(verifierCtx);
    prover.init(password, pbkdf);
    verifier.init(record);

    auto shareP   = prover.generateShare();
    auto shareV   = verifier.processShare(shareP);
    auto confirmV = verifier.getConfirmation();

    out.proverOk = prover.processShare(shareV, confirmV);
    if (!out.proverOk) return out;
    out.proverKey = prover.getSharedKey();

    out.verifierOk = verifier.processConfirmation(prover.getConfirmation());
    if (out.verifierOk) out.verifierKey = verifier.getSharedKey();
    return out;
}

static void checkSuccessfulHandshake(Curve curve, Hash hash) {
    auto ctx = makeContext(curve, hash);
    auto record = deriveVerifierRecord("password123", ctx.idProver, ctx.idVerifier,
                                       curve, fastPbkdf());
    auto out = runHandshake(ctx, ctx, "password123", record);
    CHECK(out.proverOk);
    CHECK(out.verifierOk);
    CHECK(out.proverKey.size() == (hash == Hash::SHA256 ? 32u : 64u));
    CHECK_BYTES(out.proverKey, out.verifierKey);
}

// ── Successful handshakes ──────────────────────────────────────────────────

TEST_CASE(handshake_P256_SHA256) { checkSuccessfulHandshake(Curve::P256, Hash::SHA256); }
TEST_CASE(handshake_P256_SHA512) { checkSuccessfulHandshake(Curve::P256, Hash::SHA512); }
TEST_CASE(handshake_P384_SHA256) { checkSuccessfulHandshake(Curve::P384, Hash::SHA256); }
TEST_CASE(handshake_P384_SHA512) { checkSuccessfulHandshake(Curve::P384, Hash::SHA512); }

TEST_CASE(handshake_with_default_pbkdf_parameters) {
    auto ctx = makeContext();
    PbkdfParams defaults;
    defaults.salt = crypto::ecc::Group(Curve::P256).randomScalar();   // any random salt
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, defaults);
    auto out = runHandshake(ctx, ctx, "pw", record, defaults);
    CHECK(out.proverOk && out.verifierOk);
    CHECK_BYTES(out.proverKey, out.verifierKey);
}

TEST_CASE(handshake_with_precomputed_secrets) {
    auto ctx = makeContext();
    auto secrets = deriveProverSecrets("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());
    auto record  = computeVerifierRecord(secrets, ctx.curve);

    Prover prover(ctx);
    Verifier verifier(ctx);
    prover.init(secrets);
    verifier.init(record);
    auto shareV = verifier.processShare(prover.generateShare());
    CHECK(prover.processShare(shareV, verifier.getConfirmation()));
    CHECK(verifier.processConfirmation(prover.getConfirmation()));
    CHECK_BYTES(prover.getSharedKey(), verifier.getSharedKey());
}

// ── Authentication failures ────────────────────────────────────────────────

TEST_CASE(wrong_password_fails) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("correct", ctx.idProver, ctx.idVerifier,
                                       ctx.curve, fastPbkdf());
    auto out = runHandshake(ctx, ctx, "wrong", record);
    CHECK(!out.proverOk);
}

TEST_CASE(wrong_salt_fails) {
    auto ctx = makeContext();
    PbkdfParams a = fastPbkdf(), b = fastPbkdf();
    a.salt = crypto::to_bytes("salt-a");
    b.salt = crypto::to_bytes("salt-b");
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, a);
    CHECK(!runHandshake(ctx, ctx, "pw", record, b).proverOk);
}

TEST_CASE(mismatched_identity_fails) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());
    Context other = ctx;
    other.idVerifier = "impostor";
    CHECK(!runHandshake(other, ctx, "pw", record).proverOk);
}

TEST_CASE(mismatched_context_string_fails) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());
    Context other = ctx;
    other.context = "different application";
    CHECK(!runHandshake(other, ctx, "pw", record).proverOk);
}

TEST_CASE(verifier_rejects_forged_prover_confirmation) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());

    Prover prover(ctx);
    Verifier verifier(ctx);
    prover.init("pw", fastPbkdf());
    verifier.init(record);
    auto shareV = verifier.processShare(prover.generateShare());
    CHECK(prover.processShare(shareV, verifier.getConfirmation()));

    Bytes forged = prover.getConfirmation();
    forged[0] ^= 0x01;
    CHECK(!verifier.processConfirmation(forged));
    // The verifier must not release a key to an unauthenticated prover
    CHECK_THROWS(verifier.getSharedKey(), std::logic_error);
}

TEST_CASE(prover_rejects_forged_verifier_confirmation) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());

    Prover prover(ctx);
    Verifier verifier(ctx);
    prover.init("pw", fastPbkdf());
    verifier.init(record);
    auto shareV = verifier.processShare(prover.generateShare());

    Bytes forged = verifier.getConfirmation();
    forged.back() ^= 0x80;
    CHECK(!prover.processShare(shareV, forged));
    CHECK_THROWS(prover.getSharedKey(), std::logic_error);
    CHECK_THROWS(prover.getConfirmation(), std::logic_error);
}

// Flipping a byte of the x-coordinate may or may not yield another valid curve
// point, so a tampered share must be rejected either at validation time or at
// key confirmation — but the handshake must never succeed.
TEST_CASE(tampered_shares_never_succeed) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());

    for (size_t i = 1; i <= 32; ++i) {
        // Tampered prover share
        {
            Prover prover(ctx);
            Verifier verifier(ctx);
            prover.init("pw", fastPbkdf());
            verifier.init(record);
            Bytes shareP = prover.generateShare();
            shareP[i] ^= 0x01;
            bool succeeded = false;
            try {
                auto shareV = verifier.processShare(shareP);
                succeeded = prover.processShare(shareV, verifier.getConfirmation());
            } catch (const std::invalid_argument&) {
            }
            CHECK(!succeeded);
        }
        // Tampered verifier share
        {
            Prover prover(ctx);
            Verifier verifier(ctx);
            prover.init("pw", fastPbkdf());
            verifier.init(record);
            Bytes shareV = verifier.processShare(prover.generateShare());
            shareV[i] ^= 0x01;
            bool succeeded = false;
            try {
                succeeded = prover.processShare(shareV, verifier.getConfirmation());
            } catch (const std::invalid_argument&) {
            }
            CHECK(!succeeded);
        }
    }
}

// ── Malformed shares (RFC 9383 §6: group membership checks) ────────────────

TEST_CASE(invalid_prover_shares_rejected) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());

    Prover prover(ctx);
    prover.init("pw", fastPbkdf());
    const Bytes shareP = prover.generateShare();

    Bytes offCurve = shareP;
    offCurve.back() ^= 0x01;
    Bytes compressed(shareP.begin(), shareP.begin() + 33);
    compressed[0] = static_cast<uint8_t>(0x02 | (shareP.back() & 1));

    for (const Bytes& bad : {Bytes{}, Bytes{0x00}, offCurve, compressed,
                             Bytes(shareP.begin(), shareP.end() - 1)}) {
        Verifier verifier(ctx);
        verifier.init(record);
        CHECK_THROWS(verifier.processShare(bad), std::invalid_argument);
        CHECK_THROWS(verifier.getConfirmation(), std::logic_error);
    }
}

TEST_CASE(identity_verifier_share_rejected) {
    auto ctx = makeContext();
    Prover prover(ctx);
    prover.init("pw", fastPbkdf());
    prover.generateShare();
    CHECK_THROWS(prover.processShare(Bytes{0x00}, Bytes(32, 0)), std::invalid_argument);
    CHECK_THROWS(prover.getSharedKey(), std::logic_error);
}

// ── Shares that unblind to the identity ────────────────────────────────────

// Y = w0*N is a valid curve point, but it unblinds to the identity, which makes
// Z and V the identity too. The transcript then depends on w0 alone, so someone
// who knows w0 but not L could forge confirmV and impersonate the verifier.
TEST_CASE(verifier_share_unblinding_to_identity_rejected) {
    auto ctx = makeContext();
    auto secrets = deriveProverSecrets("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());
    crypto::ecc::Group group(ctx.curve);

    Prover prover(ctx);
    prover.init(secrets);
    const Bytes shareP = prover.generateShare();

    // Forge the verifier's messages from w0 alone
    const Bytes shareV = group.mul(secrets.w0, group.N());
    const Bytes identity{0x00};
    const Bytes TT = detail::computeTranscript(ctx, group, shareP, shareV,
                                               identity, identity, secrets.w0);
    const auto ks = detail::computeKeySchedule(ctx.hash, TT);
    const Bytes confirmV = detail::computeConfirmation(ctx.hash, ks.K_confirmV, shareP);

    CHECK(group.isValidShare(shareV));
    CHECK_THROWS(prover.processShare(shareV, confirmV), std::invalid_argument);
    CHECK_THROWS(prover.getSharedKey(), std::logic_error);
}

TEST_CASE(prover_share_unblinding_to_identity_rejected) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());
    crypto::ecc::Group group(ctx.curve);

    Verifier verifier(ctx);
    verifier.init(record);
    const Bytes shareP = group.mul(record.w0, group.M());

    CHECK(group.isValidShare(shareP));
    CHECK_THROWS(verifier.processShare(shareP), std::invalid_argument);
    CHECK_THROWS(verifier.getConfirmation(), std::logic_error);
}

// ── Freshness ──────────────────────────────────────────────────────────────

TEST_CASE(shares_differ_each_session) {
    auto ctx = makeContext();
    auto secrets = deriveProverSecrets("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());
    Prover p1(ctx), p2(ctx);
    p1.init(secrets);
    p2.init(secrets);
    CHECK(p1.generateShare() != p2.generateShare());
}

TEST_CASE(keys_differ_each_session) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());
    auto a = runHandshake(ctx, ctx, "pw", record);
    auto b = runHandshake(ctx, ctx, "pw", record);
    CHECK(a.proverOk && a.verifierOk && b.proverOk && b.verifierOk);
    CHECK(a.proverKey != b.proverKey);
}

// ── Password processing ────────────────────────────────────────────────────

TEST_CASE(registration_is_deterministic) {
    auto r1 = deriveVerifierRecord("pw", "p", "v", Curve::P256, fastPbkdf());
    auto r2 = deriveVerifierRecord("pw", "p", "v", Curve::P256, fastPbkdf());
    CHECK_BYTES(r1.w0, r2.w0);
    CHECK_BYTES(r1.L, r2.L);
    CHECK(r1.w0.size() == 32);
    CHECK(r1.L.size() == 65);
}

TEST_CASE(registration_inputs_are_unambiguous) {
    // ("ab", "c") and ("a", "bc") must not collide
    auto r1 = deriveVerifierRecord("pw", "ab", "c", Curve::P256, fastPbkdf());
    auto r2 = deriveVerifierRecord("pw", "a", "bc", Curve::P256, fastPbkdf());
    auto r3 = deriveVerifierRecord("pwa", "b", "c", Curve::P256, fastPbkdf());
    CHECK(r1.w0 != r2.w0);
    CHECK(r1.w0 != r3.w0);
    CHECK(r2.w0 != r3.w0);
}

TEST_CASE(different_passwords_produce_different_records) {
    auto s1 = deriveProverSecrets("password1", "p", "v", Curve::P256, fastPbkdf());
    auto s2 = deriveProverSecrets("password2", "p", "v", Curve::P256, fastPbkdf());
    CHECK(s1.w0 != s2.w0);
    CHECK(s1.w1 != s2.w1);
    CHECK(s1.w0 != s1.w1);
}

TEST_CASE(p384_scalars_are_48_bytes) {
    auto s = deriveProverSecrets("pw", "p", "v", Curve::P384, fastPbkdf());
    CHECK(s.w0.size() == 48);
    CHECK(s.w1.size() == 48);
    CHECK(computeVerifierRecord(s, Curve::P384).L.size() == 97);
}

// ── API misuse ─────────────────────────────────────────────────────────────

TEST_CASE(out_of_order_calls_rejected) {
    auto ctx = makeContext();
    auto record = deriveVerifierRecord("pw", ctx.idProver, ctx.idVerifier, ctx.curve, fastPbkdf());

    Prover prover(ctx);
    CHECK_THROWS(prover.generateShare(), std::logic_error);
    CHECK_THROWS(prover.processShare({}, {}), std::logic_error);
    prover.init("pw", fastPbkdf());
    CHECK_THROWS(prover.init("pw", fastPbkdf()), std::logic_error);
    auto shareP = prover.generateShare();
    CHECK_THROWS(prover.generateShare(), std::logic_error);   // no share reuse
    CHECK_THROWS(prover.getSharedKey(), std::logic_error);    // not authenticated yet

    Verifier verifier(ctx);
    CHECK_THROWS(verifier.processShare(shareP), std::logic_error);
    CHECK_THROWS(verifier.processConfirmation({}), std::logic_error);
    verifier.init(record);
    auto shareV = verifier.processShare(shareP);
    CHECK_THROWS(verifier.processShare(shareP), std::logic_error);
    CHECK_THROWS(verifier.getSharedKey(), std::logic_error);  // prover not confirmed yet

    CHECK(prover.processShare(shareV, verifier.getConfirmation()));
    CHECK_THROWS(prover.processShare(shareV, verifier.getConfirmation()), std::logic_error);
    CHECK(verifier.processConfirmation(prover.getConfirmation()));
    CHECK_THROWS(verifier.processConfirmation(prover.getConfirmation()), std::logic_error);
    CHECK_BYTES(prover.getSharedKey(), verifier.getSharedKey());
}

TEST_CASE(invalid_secrets_rejected) {
    auto ctx = makeContext();
    Prover prover(ctx);
    CHECK_THROWS(prover.init(ProverSecrets{Bytes(32, 0xff), Bytes(32, 1)}), std::invalid_argument);
    CHECK_THROWS(prover.init(ProverSecrets{Bytes(31, 1), Bytes(32, 1)}), std::invalid_argument);

    Verifier verifier(ctx);
    CHECK_THROWS(verifier.init(VerifierRecord{Bytes(32, 1), Bytes{0x00}}), std::invalid_argument);
    CHECK_THROWS(computeVerifierRecord(ProverSecrets{Bytes(32, 1), Bytes(32, 0xff)}),
                 std::invalid_argument);
}

TEST_MAIN("SPAKE2+ handshake tests")
