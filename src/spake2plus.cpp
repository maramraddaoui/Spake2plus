#include "spake2plus.hpp"
#include "crypto/ecc.hpp"
#include "crypto/hkdf.hpp"
#include "crypto/aes_gcm.hpp"

#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/rand.h>
#include <stdexcept>
#include <cassert>

namespace spake2plus {

// ── Constants from RFC 9383 Section 4 ─────────────────────────────────────
//
// M and N are fixed generator points defined per curve in the RFC.
// They are "nothing-up-my-sleeve" points derived from a hash — their discrete
// log relative to the curve generator G is unknown, which is essential for
// the security proof.
//
// For P-256 (secp256r1), the compressed points are defined in RFC 9383 §D.1
// These are used directly — never substitute your own points here.

static const char* M_P256_HEX =
    "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f";
static const char* N_P256_HEX =
    "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49";

// ── Password processing (RFC 9383 §3.2) ───────────────────────────────────
//
// w0 and w1 are derived from the password using PBKDF2 or a similar KDF.
// The RFC specifies using HKDF in "expand" mode after an initial password
// hashing step. w0 is shared between prover and verifier; w1 is prover-only.
// The verifier stores L = w1 * G instead of w1 directly.

static std::vector<uint8_t> deriveScalar(
    const std::vector<uint8_t>& ikm,
    const std::string& info,
    size_t len)
{
    // HKDF-Expand with empty salt (RFC 9383 §3.2)
    return crypto::hkdf_expand(ikm, {}, info, len);
}

// ── Prover implementation ──────────────────────────────────────────────────

struct Prover::Impl {
    Context ctx;
    std::vector<uint8_t> w0, w1;
    std::vector<uint8_t> shareP;       // pA = x*G + w0*M
    std::vector<uint8_t> sharedKey;
    std::vector<uint8_t> confirmP;
    std::vector<uint8_t> ephemeralScalar; // x — random per session
    std::string aad;
    bool initialized = false;
    bool shareGenerated = false;
};

Prover::Prover(const Context& ctx) : impl_(std::make_unique<Impl>()) {
    impl_->ctx = ctx;
}

Prover::~Prover() = default;

void Prover::init(const std::string& password, const std::string& aad) {
    impl_->aad = aad;

    // Derive w0 and w1 from password || idProver || idVerifier
    // The concatenation provides domain separation between roles
    std::string ikm_str = password + impl_->ctx.idProver + impl_->ctx.idVerifier;
    std::vector<uint8_t> ikm(ikm_str.begin(), ikm_str.end());

    size_t scalar_len = (impl_->ctx.curve == Curve::P256) ? 32 : 48;
    impl_->w0 = deriveScalar(ikm, "SPAKE2+-P256-SHA256-HKDF-HMAC w0", scalar_len);
    impl_->w1 = deriveScalar(ikm, "SPAKE2+-P256-SHA256-HKDF-HMAC w1", scalar_len);
    impl_->initialized = true;
}

std::vector<uint8_t> Prover::generateShare() {
    if (!impl_->initialized)
        throw std::runtime_error("Prover::init() must be called first");

    // Generate random ephemeral scalar x in [1, n-1]
    impl_->ephemeralScalar = crypto::ecc::randomScalar(impl_->ctx.curve);

    // pA = x*G + w0*M
    // This is the core SPAKE2+ blinding: the ephemeral DH share x*G is
    // blinded by the password-derived offset w0*M. An observer cannot
    // distinguish pA from a random point without knowing w0.
    auto xG = crypto::ecc::scalarMult(impl_->ephemeralScalar, impl_->ctx.curve);
    auto w0M = crypto::ecc::scalarMultPoint(impl_->w0, M_P256_HEX, impl_->ctx.curve);
    impl_->shareP = crypto::ecc::pointAdd(xG, w0M, impl_->ctx.curve);

    impl_->shareGenerated = true;
    return impl_->shareP;
}

bool Prover::processShare(
    const std::vector<uint8_t>& pB,
    const std::vector<uint8_t>& confirmV)
{
    if (!impl_->shareGenerated)
        throw std::runtime_error("generateShare() must be called first");

    // Unblind verifier share: remove w0*N offset to get y*G
    // Z = x * (pB - w0*N)  which equals  x*y*G
    auto w0N = crypto::ecc::scalarMultPoint(impl_->w0, N_P256_HEX, impl_->ctx.curve);
    auto yG  = crypto::ecc::pointSub(pB, w0N, impl_->ctx.curve);
    auto Z   = crypto::ecc::scalarMult(impl_->ephemeralScalar, yG, impl_->ctx.curve);

    // V = w1 * yG  — used in key confirmation MAC
    auto V = crypto::ecc::scalarMult(impl_->w1, yG, impl_->ctx.curve);

    // Derive shared keys via HKDF over transcript
    // Transcript = len(idP)||idP||len(idV)||idV||pA||pB||Z||V||w0
    // (RFC 9383 §3.3 — all values length-prefixed)
    auto transcript = crypto::buildTranscript(
        impl_->ctx.idProver, impl_->ctx.idVerifier,
        impl_->shareP, pB, Z, V, impl_->w0);

    auto keys = crypto::hkdf_expand(transcript, {}, "SPAKE2+ keys", 64);
    auto Ke   = std::vector<uint8_t>(keys.begin(),      keys.begin() + 32);
    auto Ka   = std::vector<uint8_t>(keys.begin() + 32, keys.end());

    impl_->sharedKey = Ke;

    // Verify confirmV = MAC(Ka, "ConfirmV" || transcript)
    auto expectedV = crypto::hmac(Ka, "ConfirmV" + std::string(transcript.begin(), transcript.end()));
    if (expectedV != std::vector<uint8_t>(confirmV.begin(), confirmV.end()))
        return false;

    // Compute confirmP = MAC(Ka, "ConfirmP" || transcript)
    auto confirmPBytes = crypto::hmac(Ka, "ConfirmP" + std::string(transcript.begin(), transcript.end()));
    impl_->confirmP = confirmPBytes;

    return true;
}

std::vector<uint8_t> Prover::getConfirmation() const { return impl_->confirmP; }
std::vector<uint8_t> Prover::getSharedKey()    const { return impl_->sharedKey; }

// ── Verifier implementation ──────────────────────────────────────────────────

struct Verifier::Impl {
    Context ctx;
    std::vector<uint8_t> w0, L;
    std::vector<uint8_t> shareV;           // pB = y*G + w0*N
    std::vector<uint8_t> sharedKey;
    std::vector<uint8_t> confirmV;
    std::vector<uint8_t> ephemeralScalar;  // y
    std::vector<uint8_t> proverShare;      // pA
    std::vector<uint8_t> Ka;              // confirmation key, stored for verify
    std::vector<uint8_t> transcript;      // stored for confirmation verification
    std::string aad;
    bool initialized = false;
    bool shareProcessed = false;
};

Verifier::Verifier(const Context& ctx) : impl_(std::make_unique<Impl>()) {
    impl_->ctx = ctx;
}

Verifier::~Verifier() = default;

void Verifier::init(const VerifierRecord& record, const std::string& aad) {
    impl_->aad = aad;
    impl_->w0 = record.w0;
    impl_->L = record.L;
    impl_->initialized = true;
}

std::vector<uint8_t> Verifier::processShare(const std::vector<uint8_t>& pA) {
    if (!impl_->initialized)
        throw std::runtime_error("Verifier::init() must be called first");
    impl_->proverShare = pA;
    impl_->ephemeralScalar = crypto::ecc::randomScalar(impl_->ctx.curve);
    auto yG = crypto::ecc::scalarMult(impl_->ephemeralScalar, impl_->ctx.curve);
    auto w0N = crypto::ecc::scalarMultPoint(impl_->w0, N_P256_HEX, impl_->ctx.curve);
    impl_->shareV = crypto::ecc::pointAdd(yG, w0N, impl_->ctx.curve);

    // Compute Z = y * (pA - w0*M)
    auto w0M = crypto::ecc::scalarMultPoint(impl_->w0, M_P256_HEX, impl_->ctx.curve);
    auto xG  = crypto::ecc::pointSub(pA, w0M, impl_->ctx.curve);
    auto Z   = crypto::ecc::scalarMult(impl_->ephemeralScalar, xG, impl_->ctx.curve);

    // V = y * L
    auto V = crypto::ecc::scalarMult(impl_->ephemeralScalar, impl_->L, impl_->ctx.curve);

    // Build transcript and derive keys (same as prover)
    impl_->transcript = crypto::buildTranscript(
        impl_->ctx.idProver, impl_->ctx.idVerifier,
        pA, impl_->shareV, Z, V, impl_->w0);

    auto keys = crypto::hkdf_expand(impl_->transcript, {}, "SPAKE2+ keys", 64);
    auto Ke   = std::vector<uint8_t>(keys.begin(),      keys.begin() + 32);
    auto Ka   = std::vector<uint8_t>(keys.begin() + 32, keys.end());

    impl_->sharedKey = Ke;
    impl_->Ka = Ka;

    // Compute confirmV now — prover needs it to verify us
    impl_->confirmV = crypto::hmac(Ka, "ConfirmV" + std::string(impl_->transcript.begin(), impl_->transcript.end()));

    impl_->shareProcessed = true;
    return impl_->shareV;
}

bool Verifier::processConfirmation(const std::vector<uint8_t>& confirmP) {
    if (!impl_->shareProcessed)
        throw std::runtime_error("processShare() must be called first");
    auto expectedP = crypto::hmac(impl_->Ka, "ConfirmP" + std::string(impl_->transcript.begin(), impl_->transcript.end()));
    return expectedP == std::vector<uint8_t>(confirmP.begin(), confirmP.end());
}

std::vector<uint8_t> Verifier::getConfirmation() const { return impl_->confirmV; }
std::vector<uint8_t> Verifier::getSharedKey()    const { return impl_->sharedKey; }

VerifierRecord deriveVerifierRecord(
    const std::string& password,
    const std::string& idProver,
    const std::string& idVerifier,
    Curve curve,
    Hash  hash)
{
    std::string ikm_str = password + idProver + idVerifier;
    std::vector<uint8_t> ikm(ikm_str.begin(), ikm_str.end());
    size_t scalar_len = (curve == Curve::P256) ? 32 : 48;

    VerifierRecord rec;
    rec.w0 = deriveScalar(ikm, "SPAKE2+-P256-SHA256-HKDF-HMAC w0", scalar_len);
    auto w1 = deriveScalar(ikm, "SPAKE2+-P256-SHA256-HKDF-HMAC w1", scalar_len);

    // L = w1 * G — verifier stores the point, never the scalar
    // This means a verifier compromise does not leak the password directly
    rec.L = crypto::ecc::scalarMult(w1, curve);
    return rec;
}

} // namespace spake2plus
