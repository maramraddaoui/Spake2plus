#include <iostream>
#include <iomanip>
#include <sstream>
#include <string>
#include "spake2plus.hpp"
#include "config.hpp"
#include "crypto/aes_gcm.hpp"
#include "crypto/hkdf.hpp"

using spake2plus::Bytes;

static std::string toHex(const Bytes& v) {
    std::ostringstream oss;
    for (auto b : v) oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
    return oss.str();
}

int main(int argc, char* argv[]) {
    std::cout << "=== SPAKE2+ Handshake Demo ===\n\n";

    // ── Setup ──────────────────────────────────────────────────────────────
    // Usage: spake2plus_cli [config-file]   (see config/spake2plus.conf)
    spake2plus::Context ctx;
    if (argc > 1) {
        try {
            ctx = spake2plus::loadContextConfig(argv[1]);
        } catch (const std::exception& e) {
            std::cerr << "Config error: " << e.what() << "\n";
            return 1;
        }
        std::cout << "Config     : " << argv[1] << "\n";
    } else {
        ctx.curve      = spake2plus::Curve::P256;
        ctx.hash       = spake2plus::Hash::SHA256;
        ctx.context    = "spake2plus-cpp demo v1";
        ctx.idProver   = "client@example.com";
        ctx.idVerifier = "oem-server.example.com";
    }

    const std::string password = "correct-horse-battery-staple";

    // Per-user random salt, stored alongside the verifier record
    spake2plus::PbkdfParams pbkdf;
    pbkdf.salt = spake2plus::crypto::random_bytes(16);

    std::cout << "Context    : " << ctx.context    << "\n";
    std::cout << "Prover ID  : " << ctx.idProver   << "\n";
    std::cout << "Verifier ID: " << ctx.idVerifier << "\n";
    std::cout << "Password   : " << password       << "\n\n";

    try {
        // ── Registration (run once, store salt, w0 and L server-side) ──────
        std::cout << "[Registration]\n";
        auto record = spake2plus::deriveVerifierRecord(
            password, ctx.idProver, ctx.idVerifier, ctx.curve, pbkdf);
        std::cout << "  w0 : " << toHex(record.w0) << "\n";
        std::cout << "  L  : " << toHex(record.L)  << "\n\n";

        // ── Handshake ──────────────────────────────────────────────────────
        spake2plus::Prover   prover(ctx);
        spake2plus::Verifier verifier(ctx);

        prover.init(password, pbkdf);
        verifier.init(record);

        std::cout << "[Prover => Verifier]\n";
        auto shareP = prover.generateShare();
        std::cout << "  pA : " << toHex(shareP) << "\n\n";

        std::cout << "[Verifier => Prover]\n";
        auto shareV = verifier.processShare(shareP);
        std::cout << "  pB : " << toHex(shareV) << "\n";
        auto confirmV = verifier.getConfirmation();
        std::cout << "  confirmV : " << toHex(confirmV) << "\n\n";

        std::cout << "[Prover finalizes]\n";
        bool proverOk = prover.processShare(shareV, confirmV);
        std::cout << "  Verifier confirmation: " << (proverOk ? "VALID" : "INVALID") << "\n";
        if (!proverOk) {
            std::cout << "\nHandshake FAILED\n";
            return 1;
        }
        auto confirmP = prover.getConfirmation();
        std::cout << "  confirmP : " << toHex(confirmP) << "\n\n";

        std::cout << "[Verifier finalizes]\n";
        bool verifierOk = verifier.processConfirmation(confirmP);
        std::cout << "  Prover confirmation: " << (verifierOk ? "VALID" : "INVALID") << "\n\n";
        if (!verifierOk) {
            std::cout << "Handshake FAILED\n";
            return 1;
        }

        auto proverKey   = prover.getSharedKey();
        auto verifierKey = verifier.getSharedKey();
        std::cout << "[Shared Keys]\n";
        std::cout << "  Prover   key: " << toHex(proverKey)   << "\n";
        std::cout << "  Verifier key: " << toHex(verifierKey) << "\n";
        std::cout << "  Match: " << (proverKey == verifierKey ? "YES" : "NO") << "\n\n";

        // ── Use the session key: AES-256-GCM message from prover to verifier ─
        using namespace spake2plus::crypto;
        const Bytes info = to_bytes("demo AES-256-GCM key");
        const Bytes aeadKeyP = hkdf(ctx.hash, {}, proverKey,   info, 32);
        const Bytes aeadKeyV = hkdf(ctx.hash, {}, verifierKey, info, 32);

        const std::string message = "unlock vehicle";
        const Bytes nonce = random_bytes(12);   // never reuse a nonce with the same key
        auto sealed = aes_gcm_encrypt(aeadKeyP, nonce, to_bytes(message));
        auto opened = aes_gcm_decrypt(aeadKeyV, nonce, sealed.ciphertext, sealed.tag);

        std::cout << "[Encrypted message]\n";
        std::cout << "  ciphertext : " << toHex(sealed.ciphertext) << "\n";
        std::cout << "  tag        : " << toHex(sealed.tag) << "\n";
        std::cout << "  decrypted  : " << std::string(opened.begin(), opened.end()) << "\n\n";

        std::cout << "Handshake SUCCEEDED\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
}
