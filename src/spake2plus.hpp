#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include "crypto/types.hpp"

namespace spake2plus {

// Protocol parameters — both sides must use identical values.
//
// The ciphersuite is <curve>-<hash>-HKDF-<hash>-HMAC-<hash> (RFC 9383 §4).
// `context` is an application-specific string (e.g. protocol name and version)
// that is bound into the transcript; `idProver` and `idVerifier` SHOULD be
// non-empty to prevent unknown key-share attacks (RFC 9383 §3.3).
struct Context {
    Curve   curve  = Curve::P256;
    Hash    hash   = Hash::SHA256;
    std::string context;     // application context string
    std::string idProver;    // identity string of prover (client)
    std::string idVerifier;  // identity string of verifier (server)
};

// scrypt parameters for turning the password into w0 and w1 (RFC 9383 §3.2).
// The defaults are the RFC's recommended (N, r, p) = (32768, 8, 1).
// A per-user random salt, stored with the registration record, is recommended.
struct PbkdfParams {
    Bytes    salt;
    uint64_t N = 32768;
    uint64_t r = 8;
    uint64_t p = 1;
};

// Prover-side password-derived scalars (w0, w1), each reduced mod p
struct ProverSecrets {
    Bytes w0;
    Bytes w1;
};

// Registration output — stored server-side. Contains w0 and the point
// L = w1*P, never w1 itself.
struct VerifierRecord {
    Bytes w0;
    Bytes L;
};

// Derive (w0, w1) from the password and identities (RFC 9383 §3.2):
//   w0s || w1s = scrypt(len(pw) || pw || len(idProver) || idProver
//                       || len(idVerifier) || idVerifier)
//   w0 = w0s mod p,  w1 = w1s mod p
ProverSecrets deriveProverSecrets(
    const std::string& password,
    const std::string& idProver,
    const std::string& idVerifier,
    Curve curve = Curve::P256,
    const PbkdfParams& params = {});

// Compute the verifier record (w0, L = w1*P) from prover secrets
VerifierRecord computeVerifierRecord(const ProverSecrets& secrets, Curve curve = Curve::P256);

// Utility: derive the verifier record directly from the password
// (run once at registration)
VerifierRecord deriveVerifierRecord(
    const std::string& password,
    const std::string& idProver,
    const std::string& idVerifier,
    Curve curve = Curve::P256,
    const PbkdfParams& params = {});

// Per-handshake state — one instance per session, never reuse.
//
// Flow:  pA = generateShare()                           → send pA
//        ok = processShare(pB, confirmV)                ← receive pB, confirmV
//        if ok: confirmP = getConfirmation()            → send confirmP
//               key = getSharedKey()
//
// Invalid peer shares cause std::invalid_argument; calling steps out of order
// causes std::logic_error. A failed session cannot be resumed.
class Prover {
public:
    explicit Prover(const Context& ctx);
    ~Prover();
    Prover(const Prover&) = delete;
    Prover& operator=(const Prover&) = delete;

    // Step 1: derive w0, w1 from the password (or load precomputed ones)
    void init(const std::string& password, const PbkdfParams& params = {});
    void init(const ProverSecrets& secrets);

    // Step 2: generate share pA = x*P + w0*M to send to the verifier
    Bytes generateShare();

    // Step 3: receive verifier share pB and its confirmation confirmV.
    // Returns false (and aborts the session) if confirmV does not verify.
    bool processShare(const Bytes& pB, const Bytes& confirmV);

    // Output: confirmation message confirmP to send to the verifier.
    // Only available after processShare() returned true.
    Bytes getConfirmation() const;

    // Output: shared key K_shared. Only available after processShare()
    // returned true, i.e. after the verifier has been authenticated.
    Bytes getSharedKey() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Flow:  pB = processShare(pA)                          ← receive pA
//        confirmV = getConfirmation()                   → send pB, confirmV
//        ok = processConfirmation(confirmP)             ← receive confirmP
//        if ok: key = getSharedKey()
class Verifier {
public:
    explicit Verifier(const Context& ctx);
    ~Verifier();
    Verifier(const Verifier&) = delete;
    Verifier& operator=(const Verifier&) = delete;

    // Load pre-registered verifier record (w0, L)
    void init(const VerifierRecord& record);

    // Step 1: receive prover share pA, generate share pB = y*P + w0*N
    Bytes processShare(const Bytes& pA);

    // Output: confirmV to send to the prover along with pB
    Bytes getConfirmation() const;

    // Step 2: verify the prover's confirmation. Returns false (and aborts the
    // session) if it does not verify.
    bool processConfirmation(const Bytes& confirmP);

    // Output: shared key K_shared. Only available after processConfirmation()
    // returned true, i.e. after the prover has been authenticated.
    Bytes getSharedKey() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace spake2plus
