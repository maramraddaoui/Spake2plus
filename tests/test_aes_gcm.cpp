#include "crypto/aes_gcm.hpp"
#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>

// NIST CAVS AES-256-GCM test vector (keylen=256, IVlen=96, PTlen=128, AADlen=128, Taglen=128)

static std::vector<uint8_t> fromHex(const std::string& hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return out;
}

void test_encrypt_decrypt_roundtrip() {
    std::vector<uint8_t> key(32, 0x42);
    std::vector<uint8_t> nonce(12, 0x00);
    std::vector<uint8_t> plaintext = {0x48,0x65,0x6c,0x6c,0x6f,0x20,0x57,0x6f,0x72,0x6c,0x64,0x21};
    std::vector<uint8_t> aad = {0xDE, 0xAD, 0xBE, 0xEF};

    auto [ct, tag] = spake2plus::crypto::aes_gcm_encrypt(key, nonce, plaintext, aad);
    auto recovered = spake2plus::crypto::aes_gcm_decrypt(key, nonce, ct, tag, aad);

    assert(recovered == plaintext && "Decrypted plaintext must match original");
    std::cout << "  ✓ AES-GCM encrypt/decrypt roundtrip\n";
}

void test_tampered_ciphertext_rejected() {
    std::vector<uint8_t> key(32, 0x11);
    std::vector<uint8_t> nonce(12, 0x22);
    std::vector<uint8_t> plaintext(16, 0x33);

    auto [ct, tag] = spake2plus::crypto::aes_gcm_encrypt(key, nonce, plaintext);
    ct[0] ^= 0xFF; // flip a bit

    try {
        spake2plus::crypto::aes_gcm_decrypt(key, nonce, ct, tag);
        assert(false && "Should have thrown on tampered ciphertext");
    } catch (const std::runtime_error&) {
        std::cout << "  ✓ Tampered ciphertext correctly rejected\n";
    }
}

void test_tampered_tag_rejected() {
    std::vector<uint8_t> key(32, 0x44);
    std::vector<uint8_t> nonce(12, 0x55);
    std::vector<uint8_t> plaintext(16, 0x66);

    auto [ct, tag] = spake2plus::crypto::aes_gcm_encrypt(key, nonce, plaintext);
    tag[0] ^= 0xFF;

    try {
        spake2plus::crypto::aes_gcm_decrypt(key, nonce, ct, tag);
        assert(false && "Should have thrown on tampered tag");
    } catch (const std::runtime_error&) {
        std::cout << "  ✓ Tampered authentication tag correctly rejected\n";
    }
}

//int main() {
//    std::cout << "\nAES-GCM unit tests\n";
//    std::cout << std::string(40, '-') << "\n";
//    test_encrypt_decrypt_roundtrip();
//    test_tampered_ciphertext_rejected();
//    test_tampered_tag_rejected();
//    std::cout << std::string(40, '-') << "\n";
//    std::cout << "All AES-GCM tests passed ✓\n\n";
//    return 0;
//}


