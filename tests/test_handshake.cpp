#include "../src/spake2plus.h"
#include <cassert>
#include <iostream>

using namespace spake2plus;

// Tests multiple concurrent sessions with different passwords and identities
void test_multiple_sessions() {
    std::cout << "  Multiple concurrent sessions ... ";

    const std::vector<std::string> passwords = {
        "short", "a-longer-password-123", "unicode-ish-passphrase"
    };

    for (const auto& pw : passwords) {
        auto reg = registration(pw, "prover", "verifier", "CCC-R4");

        Context p, v;
        p.role = Role::Prover;   p.idProver = "prover"; p.idVerifier = "verifier";
        p.context = "CCC-R4";   p.w0 = reg.w0; p.w1 = reg.w1;
        v.role = Role::Verifier; v.idProver = "prover"; v.idVerifier = "verifier";
        v.context = "CCC-R4";   v.w0 = reg.w0; v.L = reg.L;

        Bytes X = generate_share(p);
        Bytes Y = generate_share(v);
        process_share(p, Y);
        process_share(v, X);

        assert(p.Ke == v.Ke && "Session keys must match");

        Bytes cp = compute_confirmation(p);
        Bytes cv = compute_confirmation(v);
        assert(verify_confirmation(p, cv) && "Prover must accept verifier confirmation");
        assert(verify_confirmation(v, cp) && "Verifier must accept prover confirmation");
    }
    std::cout << "PASS\n";
}

// Each session must produce a different Ke even for the same password
void test_session_keys_are_unique() {
    std::cout << "  Session keys are unique across sessions ... ";

    auto reg = registration("same-password", "p", "v", "ctx");
    std::vector<Bytes> seen_keys;

    for (int i = 0; i < 5; i++) {
        Context p, v;
        p.role = Role::Prover;   p.idProver = "p"; p.idVerifier = "v";
        p.context = "ctx";       p.w0 = reg.w0; p.w1 = reg.w1;
        v.role = Role::Verifier; v.idProver = "p"; v.idVerifier = "v";
        v.context = "ctx";       v.w0 = reg.w0; v.L = reg.L;

        process_share(p, generate_share(v));
        process_share(v, p.XY_point);  // simplified — use X from p

        for (const auto& k : seen_keys)
            assert(k != p.Ke && "Session keys must be unique per session");
        seen_keys.push_back(p.Ke);
    }
    std::cout << "PASS\n";
}

int main() {
    std::cout << "Handshake Integration Tests\n";
    std::cout << "===========================\n";
    test_multiple_sessions();
    test_session_keys_are_unique();
    std::cout << "\nAll handshake tests passed\n";
    return 0;
}
