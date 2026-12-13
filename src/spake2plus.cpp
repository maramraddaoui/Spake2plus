#include "spake2plus.hpp"
#include "spake2plus_detail.hpp"
#include "crypto/ecc.hpp"
#include "crypto/hkdf.hpp"
#include "crypto/scrypt.hpp"

#include <stdexcept>

namespace spake2plus {

using crypto::ecc::Group;

// Scalars supplied by the caller (w0, w1) must be fixed-width and already
// reduced mod p, so that their transcript encoding is canonical.
static void checkScalar(const Group& group, const Bytes& s, const char* name) {
    if (s.size() != group.scalarSize() || group.reduceScalar(s) != s)
        throw std::invalid_argument(std::string(name) + " is not a valid scalar for this curve");
}

// ── RFC 9383 Appendix A building blocks ───────────────────────────────────

namespace detail {

Bytes computeShareP(const Group& group, const Bytes& w0, const Bytes& x) {
    // X = x*P + w0*M
    // The ephemeral DH share x*P is blinded by the password-derived offset
    // w0*M. An observer cannot distinguish X from a random point without w0.
    return group.add(group.mulGenerator(x), group.mul(w0, group.M()));
}

Bytes computeShareV(const Group& group, const Bytes& w0, const Bytes& y) {
    // Y = y*P + w0*N
    return group.add(group.mulGenerator(y), group.mul(w0, group.N()));
}

SharedValues proverFinish(const Group& group, const Bytes& w0, const Bytes& w1,
                          const Bytes& x, const Bytes& Y) {
    if (!group.isValidShare(Y))
        throw std::invalid_argument("Invalid verifier share");

    // Unblind the verifier share: Y - w0*N = y*P
    // (the cofactor h is 1 for all supported curves)
    const Bytes yP = group.sub(Y, group.mul(w0, group.N()));

    // Y = w0*N unblinds to the identity, making Z and V the identity too. The
    // transcript would then depend on w0 alone, so a peer that knows w0 but not
    // L could pass key confirmation. RFC 9383 does not ask for this check (it
    // allows y = 0); an honest verifier trips it with probability 1/p.
    if (group.isIdentity(yP))
        throw std::invalid_argument("Invalid verifier share");

    return { group.mul(x, yP),      // Z = x*y*P
             group.mul(w1, yP) };   // V = w1*y*P
}

SharedValues verifierFinish(const Group& group, const Bytes& w0, const Bytes& L,
                            const Bytes& y, const Bytes& X) {
    if (!group.isValidShare(X))
        throw std::invalid_argument("Invalid prover share");

    // Unblind the prover share: X - w0*M = x*P
    const Bytes xP = group.sub(X, group.mul(w0, group.M()));

    // X = w0*M unblinds to the identity (x = 0), so Z would be the identity and
    // the session would rest on V alone. Rejected like its proverFinish mirror.
    if (group.isIdentity(xP))
        throw std::invalid_argument("Invalid prover share");

    return { group.mul(y, xP),      // Z = y*x*P
             group.mul(y, L) };     // V = y*w1*P
}

Bytes computeTranscript(const Context& ctx, const Group& group,
                        const Bytes& shareP, const Bytes& shareV,
                        const Bytes& Z, const Bytes& V, const Bytes& w0) {
    using crypto::append_length_prefixed;
    using crypto::to_bytes;

    Bytes TT;
    append_length_prefixed(TT, to_bytes(ctx.context));
    append_length_prefixed(TT, to_bytes(ctx.idProver));
    append_length_prefixed(TT, to_bytes(ctx.idVerifier));
    append_length_prefixed(TT, group.M());
    append_length_prefixed(TT, group.N());
    append_length_prefixed(TT, shareP);
    append_length_prefixed(TT, shareV);
    append_length_prefixed(TT, Z);
    append_length_prefixed(TT, V);
    append_length_prefixed(TT, w0);
    return TT;
}

KeySchedule computeKeySchedule(Hash hash, const Bytes& TT) {
    const size_t hash_len = crypto::hash_length(hash);

    KeySchedule ks;
    ks.K_main = crypto::digest(hash, TT);

    Bytes confirmation = crypto::hkdf(hash, {}, ks.K_main,
                                      crypto::to_bytes("ConfirmationKeys"), 2 * hash_len);
    ks.K_confirmP.assign(confirmation.begin(), confirmation.begin() + hash_len);
    ks.K_confirmV.assign(confirmation.begin() + hash_len, confirmation.end());
    crypto::secure_wipe(confirmation);

    ks.K_shared = crypto::hkdf(hash, {}, ks.K_main, crypto::to_bytes("SharedKey"), hash_len);
    return ks;
}

Bytes computeConfirmation(Hash hash, const Bytes& key, const Bytes& share) {
    return crypto::hmac(hash, key, share);
}

static void wipe(KeySchedule& ks) {
    crypto::secure_wipe(ks.K_main);
    crypto::secure_wipe(ks.K_confirmP);
    crypto::secure_wipe(ks.K_confirmV);
    crypto::secure_wipe(ks.K_shared);
}

} // namespace detail

// ── Password processing (RFC 9383 §3.2) ───────────────────────────────────

ProverSecrets deriveProverSecrets(
    const std::string& password,
    const std::string& idProver,
    const std::string& idVerifier,
    Curve curve,
    const PbkdfParams& params)
{
    Group group(curve);

    // Length-prefixing every field makes the encoding unambiguous:
    // ("ab", "c") and ("a", "bc") produce different inputs.
    Bytes input;
    crypto::append_length_prefixed(input, crypto::to_bytes(password));
    crypto::append_length_prefixed(input, crypto::to_bytes(idProver));
    crypto::append_length_prefixed(input, crypto::to_bytes(idVerifier));

    // Each half is ceil(log2(p)) + 64 bits so the reduction mod p has
    // negligible bias (80 bytes in total for P-256)
    const size_t half = group.scalarSize() + 8;
    Bytes out = crypto::scrypt(input, params.salt, params.N, params.r, params.p, 2 * half);
    crypto::secure_wipe(input);

    ProverSecrets secrets;
    secrets.w0 = group.reduceScalar(Bytes(out.begin(), out.begin() + half));
    secrets.w1 = group.reduceScalar(Bytes(out.begin() + half, out.end()));
    crypto::secure_wipe(out);
    return secrets;
}

VerifierRecord computeVerifierRecord(const ProverSecrets& secrets, Curve curve) {
    Group group(curve);
    checkScalar(group, secrets.w0, "w0");
    checkScalar(group, secrets.w1, "w1");

    // L = w1*P — the verifier stores the point, never the scalar w1
    VerifierRecord rec;
    rec.w0 = secrets.w0;
    rec.L  = group.mulGenerator(secrets.w1);
    return rec;
}

VerifierRecord deriveVerifierRecord(
    const std::string& password,
    const std::string& idProver,
    const std::string& idVerifier,
    Curve curve,
    const PbkdfParams& params)
{
    ProverSecrets secrets = deriveProverSecrets(password, idProver, idVerifier, curve, params);
    VerifierRecord rec = computeVerifierRecord(secrets, curve);
    crypto::secure_wipe(secrets.w1);
    return rec;
}

// ── Prover implementation ─────────────────────────────────────────────────

struct Prover::Impl {
    enum class State { Created, Initialized, ShareSent, Confirmed, Failed };

    Context ctx;
    Group   group;
    State   state = State::Created;
    Bytes   w0, w1;
    Bytes   x;          // ephemeral scalar — random per session
    Bytes   shareP;     // X = x*P + w0*M
    Bytes   confirmP;
    Bytes   sharedKey;

    explicit Impl(const Context& c) : ctx(c), group(c.curve) {}
    ~Impl() {
        for (Bytes* b : {&w0, &w1, &x, &sharedKey}) crypto::secure_wipe(*b);
    }
};

Prover::Prover(const Context& ctx) : impl_(std::make_unique<Impl>(ctx)) {}

Prover::~Prover() = default;

void Prover::init(const std::string& password, const PbkdfParams& params) {
    ProverSecrets secrets = deriveProverSecrets(
        password, impl_->ctx.idProver, impl_->ctx.idVerifier, impl_->ctx.curve, params);
    init(secrets);
    crypto::secure_wipe(secrets.w0);
    crypto::secure_wipe(secrets.w1);
}

void Prover::init(const ProverSecrets& secrets) {
    if (impl_->state != Impl::State::Created)
        throw std::logic_error("Prover::init() may only be called once");
    checkScalar(impl_->group, secrets.w0, "w0");
    checkScalar(impl_->group, secrets.w1, "w1");
    impl_->w0 = secrets.w0;
    impl_->w1 = secrets.w1;
    impl_->state = Impl::State::Initialized;
}

Bytes Prover::generateShare() {
    if (impl_->state != Impl::State::Initialized)
        throw std::logic_error("Prover::generateShare() requires init() and may only be called once");

    impl_->x = impl_->group.randomScalar();
    impl_->shareP = detail::computeShareP(impl_->group, impl_->w0, impl_->x);
    impl_->state = Impl::State::ShareSent;
    return impl_->shareP;
}

bool Prover::processShare(const Bytes& pB, const Bytes& confirmV) {
    if (impl_->state != Impl::State::ShareSent)
        throw std::logic_error("Prover::processShare() requires generateShare() and may only be called once");

    // Any exit other than full success leaves the session unusable
    impl_->state = Impl::State::Failed;

    auto shared = detail::proverFinish(impl_->group, impl_->w0, impl_->w1, impl_->x, pB);
    crypto::secure_wipe(impl_->x);

    Bytes TT = detail::computeTranscript(impl_->ctx, impl_->group,
                                         impl_->shareP, pB, shared.Z, shared.V, impl_->w0);
    auto ks = detail::computeKeySchedule(impl_->ctx.hash, TT);
    crypto::secure_wipe(TT);

    // The verifier must prove knowledge of the shared secrets first
    Bytes expectedV = detail::computeConfirmation(impl_->ctx.hash, ks.K_confirmV, impl_->shareP);
    if (!crypto::constant_time_equal(expectedV, confirmV)) {
        detail::wipe(ks);
        return false;
    }

    impl_->confirmP  = detail::computeConfirmation(impl_->ctx.hash, ks.K_confirmP, pB);
    impl_->sharedKey = ks.K_shared;
    detail::wipe(ks);
    impl_->state = Impl::State::Confirmed;
    return true;
}

Bytes Prover::getConfirmation() const {
    if (impl_->state != Impl::State::Confirmed)
        throw std::logic_error("Prover confirmation is only available after a successful processShare()");
    return impl_->confirmP;
}

Bytes Prover::getSharedKey() const {
    if (impl_->state != Impl::State::Confirmed)
        throw std::logic_error("Shared key is only available after the verifier has been authenticated");
    return impl_->sharedKey;
}

// ── Verifier implementation ───────────────────────────────────────────────

struct Verifier::Impl {
    enum class State { Created, Initialized, ShareSent, Confirmed, Failed };

    Context ctx;
    Group   group;
    State   state = State::Created;
    Bytes   w0, L;
    Bytes   confirmV;
    Bytes   expectedConfirmP;
    Bytes   sharedKey;   // only released after the prover is authenticated

    explicit Impl(const Context& c) : ctx(c), group(c.curve) {}
    ~Impl() {
        for (Bytes* b : {&w0, &expectedConfirmP, &sharedKey}) crypto::secure_wipe(*b);
    }
};

Verifier::Verifier(const Context& ctx) : impl_(std::make_unique<Impl>(ctx)) {}

Verifier::~Verifier() = default;

void Verifier::init(const VerifierRecord& record) {
    if (impl_->state != Impl::State::Created)
        throw std::logic_error("Verifier::init() may only be called once");
    checkScalar(impl_->group, record.w0, "w0");
    if (!impl_->group.isValidShare(record.L))
        throw std::invalid_argument("L is not a valid point for this curve");
    impl_->w0 = record.w0;
    impl_->L  = record.L;
    impl_->state = Impl::State::Initialized;
}

Bytes Verifier::processShare(const Bytes& pA) {
    if (impl_->state != Impl::State::Initialized)
        throw std::logic_error("Verifier::processShare() requires init() and may only be called once");

    impl_->state = Impl::State::Failed;

    Bytes y = impl_->group.randomScalar();
    auto shared = detail::verifierFinish(impl_->group, impl_->w0, impl_->L, y, pA);
    Bytes shareV = detail::computeShareV(impl_->group, impl_->w0, y);
    crypto::secure_wipe(y);

    Bytes TT = detail::computeTranscript(impl_->ctx, impl_->group,
                                         pA, shareV, shared.Z, shared.V, impl_->w0);
    auto ks = detail::computeKeySchedule(impl_->ctx.hash, TT);
    crypto::secure_wipe(TT);

    impl_->confirmV         = detail::computeConfirmation(impl_->ctx.hash, ks.K_confirmV, pA);
    impl_->expectedConfirmP = detail::computeConfirmation(impl_->ctx.hash, ks.K_confirmP, shareV);
    impl_->sharedKey        = ks.K_shared;
    detail::wipe(ks);

    impl_->state = Impl::State::ShareSent;
    return shareV;
}

Bytes Verifier::getConfirmation() const {
    if (impl_->state != Impl::State::ShareSent && impl_->state != Impl::State::Confirmed)
        throw std::logic_error("Verifier confirmation is only available after processShare()");
    return impl_->confirmV;
}

bool Verifier::processConfirmation(const Bytes& confirmP) {
    if (impl_->state != Impl::State::ShareSent)
        throw std::logic_error("Verifier::processConfirmation() requires processShare() and may only be called once");

    if (!crypto::constant_time_equal(impl_->expectedConfirmP, confirmP)) {
        crypto::secure_wipe(impl_->sharedKey);
        impl_->sharedKey.clear();
        impl_->state = Impl::State::Failed;
        return false;
    }
    impl_->state = Impl::State::Confirmed;
    return true;
}

Bytes Verifier::getSharedKey() const {
    if (impl_->state != Impl::State::Confirmed)
        throw std::logic_error("Shared key is only available after the prover has been authenticated");
    return impl_->sharedKey;
}

} // namespace spake2plus
