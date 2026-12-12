#pragma once
// RFC 9383 Appendix A building blocks. These take the ephemeral scalars x and y
// explicitly so they can be checked against the RFC's test vectors (Appendix C).
// Applications should use the Prover and Verifier classes instead.
#include "spake2plus.hpp"
#include "crypto/ecc.hpp"

namespace spake2plus::detail {

struct SharedValues {
    Bytes Z;
    Bytes V;
};

struct KeySchedule {
    Bytes K_main;
    Bytes K_confirmP;
    Bytes K_confirmV;
    Bytes K_shared;
};

// X = x*P + w0*M
Bytes computeShareP(const crypto::ecc::Group& group, const Bytes& w0, const Bytes& x);

// Y = y*P + w0*N
Bytes computeShareV(const crypto::ecc::Group& group, const Bytes& w0, const Bytes& y);

// Z = h*x*(Y - w0*N),  V = h*w1*(Y - w0*N)
// Throws std::invalid_argument if Y is not a valid share or unblinds to the
// identity (Y = w0*N).
SharedValues proverFinish(const crypto::ecc::Group& group,
                          const Bytes& w0, const Bytes& w1,
                          const Bytes& x, const Bytes& Y);

// Z = h*y*(X - w0*M),  V = h*y*L
// Throws std::invalid_argument if X is not a valid share or unblinds to the
// identity (X = w0*M).
SharedValues verifierFinish(const crypto::ecc::Group& group,
                            const Bytes& w0, const Bytes& L,
                            const Bytes& y, const Bytes& X);

// TT = len(Context)||Context || len(idProver)||idProver || len(idVerifier)||idVerifier
//   || len(M)||M || len(N)||N || len(shareP)||shareP || len(shareV)||shareV
//   || len(Z)||Z || len(V)||V || len(w0)||w0
Bytes computeTranscript(const Context& ctx, const crypto::ecc::Group& group,
                        const Bytes& shareP, const Bytes& shareV,
                        const Bytes& Z, const Bytes& V, const Bytes& w0);

// K_main = Hash(TT)
// K_confirmP || K_confirmV = KDF(nil, K_main, "ConfirmationKeys")
// K_shared = KDF(nil, K_main, "SharedKey")
KeySchedule computeKeySchedule(Hash hash, const Bytes& TT);

// MAC(key, share) — confirmP = MAC(K_confirmP, shareV), confirmV = MAC(K_confirmV, shareP)
Bytes computeConfirmation(Hash hash, const Bytes& key, const Bytes& share);

} // namespace spake2plus::detail
