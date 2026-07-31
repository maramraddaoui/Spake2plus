#include <iostream>
#include <iomanip>
#include <sstream>
#include "spake2plus.hpp"

static std::string toHex(const std::vector<uint8_t>& v) {
    std::ostringstream oss;
    for (auto b : v) oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
    return oss.str();
}

int main() {
    std::cout << "=== SPAKE2+ Handshake Demo ===\n\n";

    // ── Setup ──────────────────────────────────────────────────────────────
    spake2plus::Context ctx;
    ctx.curve      = spake2plus::Curve::P256;
    ctx.hash       = spake2plus::Hash::SHA256;
    ctx.idProver   = "client@example.com";
    ctx.idVerifier = "oem-server.example.com";

    const std::string password = "correct-horse-battery-staple";

    std::cout << "Prover ID  : " << ctx.idProver   << "\n";
    std::cout << "Verifier ID: " << ctx.idVerifier  << "\n";
    std::cout << "Password   : " << password         << "\n\n";

    // ── Registration (run once, store w0 and L server-side) ───────────────
    std::cout << "[Registration]\n";
    auto record = spake2plus::deriveVerifierRecord(
        password, ctx.idProver, ctx.idVerifier);
    std::cout << "  w0 : " << toHex(record.w0) << "\n";
    std::cout << "  L  : " << toHex(record.L)  << "\n\n";

    // ── Handshake ──────────────────────────────────────────────────────────
    spake2plus::Prover   prover(ctx);
    spake2plus::Verifier verifier(ctx);

    prover.init(password);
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
    auto confirmP = prover.getConfirmation();
    std::cout << "  confirmP : " << toHex(confirmP) << "\n\n";

    std::cout << "[Verifier finalizes]\n";
    bool verifierOk = verifier.processConfirmation(confirmP);
    std::cout << "  Prover confirmation: " << (verifierOk ? "VALID" : "INVALID") << "\n\n";

    std::cout << "[Shared Keys]\n";
    std::cout << "  Prover   key: " << toHex(prover.getSharedKey())   << "\n";
    std::cout << "  Verifier key: " << toHex(verifier.getSharedKey()) << "\n";
    std::cout << "  Match: "
              << (prover.getSharedKey() == verifier.getSharedKey() ? "YES" : "NO")
              << "\n\n";

    std::cout << "Handshake " << (proverOk && verifierOk ? "SUCCEEDED" : "FAILED") << "\n";
    return (proverOk && verifierOk) ? 0 : 1;
}
