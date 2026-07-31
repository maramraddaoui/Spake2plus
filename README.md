# SPAKE2+ in C++

A clean, well-documented C++ implementation of the **SPAKE2+** Password-Authenticated Key Exchange protocol — as specified in [RFC 9383](https://datatracker.ietf.org/doc/html/rfc9383).

Built to demonstrate production-grade cryptographic protocol engineering: correct ECC arithmetic, proper HKDF key derivation, authenticated encryption, and a fully verified handshake with mutual confirmation.

---

## What is SPAKE2+?

SPAKE2+ lets two parties establish a shared session key using only a password — without ever transmitting the password or anything that reveals it. The verifier (server) stores a derived record `(w0, L)` from which the password cannot be recovered, meaning a server compromise does not directly expose user credentials.

It is used in **CCC Digital Key Release 3/4** for Smart Access and Digital Key systems in connected vehicles.

---

## Features

- Full SPAKE2+ handshake (Prover ↔ Verifier) over P-256
- HKDF key derivation (RFC 5869) with official test vectors
- AES-256-GCM authenticated encryption
- Mutual key confirmation (both sides verify the other knows the password)
- Forward secrecy — fresh ephemeral scalars per session
- Tamper detection — modified shares and tags are rejected
- Unit tests covering correctness, wrong password, forward secrecy, and tampering

---

## Requirements

| Tool | Version | Purpose |
|---|---|---|
| [CMake](https://cmake.org/) | ≥ 3.16 | Build system |
| [Conan](https://conan.io/) | ≥ 2.0 | Dependency manager |
| C++ compiler | C++17 | GCC 9+, Clang 10+, MSVC 2019+ |
| Python | ≥ 3.8 | Required by Conan |

OpenSSL is fetched automatically by Conan — no manual installation needed.

---

## Installation & Build

### Step 1 — Install Conan

```bash
pip install conan
```

### Step 2 — Detect your build profile (first time only)

```bash
conan profile detect --force
```

This auto-detects your compiler and OS. Verify it looks correct:

```bash
conan profile show
```

### Step 3 — Clone the repository

```bash
git clone https://github.com/maram-raddaoui/spake2plus-cpp
cd spake2plus-cpp
```

### Step 4 — Build

```bash
./scripts/build.sh
```

This runs three steps automatically:
1. `conan install` — downloads and builds OpenSSL for your platform
2. `cmake` configure — generates build files with Conan's toolchain
3. `cmake --build` — compiles the library, CLI, and tests

**Windows users:** run the three commands from `build.sh` manually in PowerShell, or use WSL.

---

## Manual Build (without the script)

```bash
# Install dependencies
conan install . --output-folder=build --build=missing -s build_type=Release

# Configure
cmake -S . -B build \
    -DCMAKE_TOOLCHAIN_FILE=build/conan_toolchain.cmake \
    -DCMAKE_BUILD_TYPE=Release

# Build
cmake --build build -j4
```

---

## Run

```bash
# Full handshake demo
./build/spake2plus_cli

# Run all unit tests
cd build && ctest --output-on-failure
```

**Example output:**
```
=== SPAKE2+ Handshake Demo ===

Prover ID  : client@example.com
Verifier ID: oem-server.example.com
Password   : correct-horse-battery-staple

[Registration]
  w0 : 3b4f2a...
  L  : 02a91c...

[Prover → Verifier]
  pA : 03f72e...

[Verifier → Prover]
  pB : 02c84a...
  confirmV : 9f3d1a...

[Prover finalizes]
  Verifier confirmation: ✓ VALID
  confirmP : 7a2b9c...

[Verifier finalizes]
  Prover confirmation: ✓ VALID

[Shared Keys]
  Prover   key: a3f9...
  Verifier key: a3f9...
  Match: ✓ YES

Handshake SUCCEEDED ✓
```

---

## Project Structure

```
spake2plus-cpp/
├── conanfile.py              # Conan dependencies (OpenSSL, GTest)
├── CMakeLists.txt            # Build configuration
├── src/
│   ├── spake2plus.hpp        # Public API — Prover, Verifier, Context
│   ├── spake2plus.cpp        # Handshake logic with inline RFC annotations
│   └── crypto/
│       ├── ecc.hpp / .cpp    # ECC point arithmetic (OpenSSL wrapper)
│       ├── hkdf.hpp / .cpp   # HKDF-Extract, HKDF-Expand, transcript builder
│       └── aes_gcm.hpp / .cpp # AES-256-GCM encrypt / decrypt
├── tests/
│   ├── test_spake2plus.cpp   # Handshake correctness, wrong password, forward secrecy
│   ├── test_hkdf.cpp         # RFC 5869 official test vectors
│   └── test_aes_gcm.cpp      # Roundtrip, tampered ciphertext, tampered tag
├── docs/
│   └── how_it_works.md       # Full annotated mathematical walkthrough
└── scripts/
    └── build.sh              # One-command build
```

---

## Security Notes

This implementation is for **educational and demonstration purposes**.
Before using in production:

- The M and N points are taken verbatim from RFC 9383 Appendix D — do not substitute your own
- Nonces for AES-GCM must never be reused under the same key
- The password hashing step should use Argon2 or PBKDF2 before HKDF in production
- Side-channel resistance (constant-time comparisons) should be audited for your platform

---

## References

- [RFC 9383 — SPAKE2+](https://datatracker.ietf.org/doc/html/rfc9383)
- [RFC 5869 — HKDF](https://datatracker.ietf.org/doc/html/rfc5869)
- [CCC Digital Key Specification](https://carconnectivity.org/digital-key/)
- [docs/how_it_works.md](./docs/how_it_works.md) — mathematical walkthrough

---

## Author

**Maram Raddaoui** — Cryptographic Protocol Engineer  
[raddaouimaram@gmail.com](mailto:raddaouimaram@gmail.com) · [LinkedIn](https://linkedin.com/in/raddaoui-maram)
