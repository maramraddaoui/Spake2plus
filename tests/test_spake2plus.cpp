#include "spake2plus.hpp"
#include <cassert>
#include <iostream>
#include <stdexcept>

// ── Helpers ────────────────────────────────────────────────────────────────

static void pass(const char* name) { std::cout << "  ✓ " << name << "\n"; }
static void fail(const char* name, const char* reason) {
    std::cerr << "  ✗ " << name << ": " << reason << "\n";
    std::exit(1);
}

// ── Test cases ─────────────────────────────────────────────────────────────

void test_full_handshake_succeeds() {
    spake2plus::Context ctx;
    ctx.idProver   = "prover";
    ctx.idVerifier = "verifier";

    auto record = spake2plus::deriveVerifierRecord("password123", "prover", "verifier");

    spake2plus::Prover   prover(ctx);
    spake2plus::Verifier verifier(ctx);
    prover.init("password123");
    verifier.init(record);

    auto shareP  = prover.generateShare();
    auto shareV  = verifier.processShare(shareP);
    auto confirmV = verifier.getConfirmation();

    bool ok = prover.processShare(shareV, confirmV);
    assert(ok && "Prover should accept valid verifier confirmation");

    bool ok2 = verifier.processConfirmation(prover.getConfirmation());
    assert(ok2 && "Verifier should accept valid prover confirmation");

    assert(prover.getSharedKey() == verifier.getSharedKey() &&
           "Shared keys must be identical on both sides");

    pass("full handshake succeeds with correct password");
}

void test_wrong_password_fails() {
    spake2plus::Context ctx;
    ctx.idProver   = "prover";
    ctx.idVerifier = "verifier";

    // Verifier registered with "correct", prover uses "wrong"
    auto record = spake2plus::deriveVerifierRecord("correct", "prover", "verifier");

    spake2plus::Prover   prover(ctx);
    spake2plus::Verifier verifier(ctx);
    prover.init("wrong");
    verifier.init(record);

    auto shareP   = prover.generateShare();
    auto shareV   = verifier.processShare(shareP);
    auto confirmV = verifier.getConfirmation();

    // Prover should reject the confirmation because keys will differ
    bool ok = prover.processShare(shareV, confirmV);
    assert(!ok && "Prover must reject confirmation when password is wrong");

    pass("wrong password causes handshake failure");
}

void test_shares_differ_each_session() {
    spake2plus::Context ctx;
    ctx.idProver   = "prover";
    ctx.idVerifier = "verifier";

    spake2plus::Prover p1(ctx), p2(ctx);
    p1.init("password");
    p2.init("password");

    auto share1 = p1.generateShare();
    auto share2 = p2.generateShare();

    // Shares must be different because ephemeral scalars are random
    assert(share1 != share2 && "Each session must produce a unique share");
    pass("shares are unique per session (ephemeral randomness)");
}

void test_keys_differ_each_session() {
    spake2plus::Context ctx;
    ctx.idProver   = "prover";
    ctx.idVerifier = "verifier";

    auto record = spake2plus::deriveVerifierRecord("password", "prover", "verifier");

    auto runHandshake = [&]() -> std::vector<uint8_t> {
        spake2plus::Prover   prover(ctx);
        spake2plus::Verifier verifier(ctx);
        prover.init("password");
        verifier.init(record);
        auto shareP   = prover.generateShare();
        auto shareV   = verifier.processShare(shareP);
        auto confirmV = verifier.getConfirmation();
        prover.processShare(shareV, confirmV);
        verifier.processConfirmation(prover.getConfirmation());
        return prover.getSharedKey();
    };

    auto key1 = runHandshake();
    auto key2 = runHandshake();
    assert(key1 != key2 && "Session keys must differ across sessions (forward secrecy)");
    pass("session keys are unique per handshake (forward secrecy)");
}

void test_tampered_share_fails() {
    spake2plus::Context ctx;
    ctx.idProver   = "prover";
    ctx.idVerifier = "verifier";

    auto record = spake2plus::deriveVerifierRecord("password", "prover", "verifier");

    spake2plus::Prover   prover(ctx);
    spake2plus::Verifier verifier(ctx);
    prover.init("password");
    verifier.init(record);

    auto shareP = prover.generateShare();
    // Flip a byte in the prover share to simulate MITM tampering
    auto tampered = shareP;
    tampered[1] ^= 0xFF;

    try {
        verifier.processShare(tampered);
        fail("tampered share rejected", "expected exception not thrown");
    } catch (const std::exception&) {
        pass("tampered prover share is rejected by verifier");
    }
}

// ── Main ───────────────────────────────────────────────────────────────────

int main() {
    std::cout << "\nSPAKE2+ unit tests\n";
    std::cout << std::string(40, '-') << "\n";

    test_full_handshake_succeeds();
    test_wrong_password_fails();
    test_shares_differ_each_session();
    test_keys_differ_each_session();
    test_tampered_share_fails();

    std::cout << std::string(40, '-') << "\n";
    std::cout << "All tests passed ✓\n\n";
    return 0;
}
