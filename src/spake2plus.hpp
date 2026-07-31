#pragma once
#include <vector>
#include <string>
#include <cstdint>
#include <memory>

namespace spake2plus {

// Supported elliptic curves
enum class Curve { P256, P384 };

// Supported hash algorithms
enum class Hash { SHA256, SHA512 };

// SPAKE2+ context — holds all state for one side of the handshake
struct Context {
    Curve   curve  = Curve::P256;
    Hash    hash   = Hash::SHA256;
    std::string idProver;    // identity string of prover (client)
    std::string idVerifier;  // identity string of verifier (server)
};

// Registration output — produced by verifier setup, stored server-side
struct VerifierRecord {
    std::vector<uint8_t> w0;   // first password-derived scalar
    std::vector<uint8_t> L;    // second password-derived point (verifier)
};

// Per-handshake state — one instance per session, never reuse
class Prover {
public:
    explicit Prover(const Context& ctx);

    ~Prover();

    // Step 1: derive w0, w1 from password + identity info
    void   init(const std::string& password,
                const std::string& aad = "");

    // Step 2: generate share pA to send to verifier
    std::vector<uint8_t> generateShare();

    // Step 3: receive verifier share pB, compute session keys
    bool   processShare(const std::vector<uint8_t>& pB,
                        const std::vector<uint8_t>& confirmV);

    // Output: MAC confirmation message to send to verifier
    std::vector<uint8_t> getConfirmation() const;

    // Output: shared symmetric key (same on both sides if handshake succeeded)
    std::vector<uint8_t> getSharedKey() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class Verifier {
public:
    explicit Verifier(const Context& ctx);

    ~Verifier();

    // Load pre-registered verifier record (w0, L)
    void   init(const VerifierRecord& record,
                const std::string& aad = "");

    // Step 1: receive prover share pA, generate share pB
    std::vector<uint8_t> processShare(const std::vector<uint8_t>& pA);

    // Step 2: verify prover confirmation, finalize session
    bool   processConfirmation(const std::vector<uint8_t>& confirmP);

    // Output: MAC confirmation to send back to prover
    std::vector<uint8_t> getConfirmation() const;

    // Output: shared symmetric key
    std::vector<uint8_t> getSharedKey() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Utility: derive verifier record from password (run once at registration)
VerifierRecord deriveVerifierRecord(
    const std::string& password,
    const std::string& idProver,
    const std::string& idVerifier,
    Curve curve = Curve::P256,
    Hash  hash  = Hash::SHA256
);

} // namespace spake2plus
