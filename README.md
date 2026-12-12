# SPAKE2+ in C++

A clean, well-documented C++ implementation of the **SPAKE2+** Password-Authenticated Key Exchange protocol — as specified in [RFC 9383](https://datatracker.ietf.org/doc/html/rfc9383).

Built to demonstrate production-grade cryptographic protocol engineering: correct ECC arithmetic, proper HKDF key derivation, authenticated encryption, and a fully verified handshake with mutual confirmation.

---

## What is SPAKE2+?

SPAKE2+ lets two parties establish a shared session key using only a password — without ever transmitting the password or anything that reveals it. The verifier (server) stores a derived record `(w0, L)` from which the password cannot be recovered, meaning a server compromise does not directly expose user credentials.

It is used in **CCC Digital Key Release 3/4** for Smart Access and Digital Key systems in connected vehicles.

---

## Features

- Full SPAKE2+ handshake (Prover ↔ Verifier) following RFC 9383 — transcript, key schedule and key confirmation
- Ciphersuites P256/P384 × SHA256/SHA512 (`<curve>-<hash>-HKDF-<hash>-HMAC-<hash>`), verified against the RFC 9383 Appendix C test vectors
- Password processing with scrypt (RFC 7914) and the RFC's recommended parameters (N=32768, r=8, p=1)
- Group-membership checks on every received share (identity, off-curve and malformed points are rejected)
- Shares that unblind to the identity (`w0*M`, `w0*N`) are rejected too — stricter than RFC 9383 requires, so key confirmation cannot be forged from `w0` alone
- Mutual key confirmation with constant-time MAC comparison; the shared key is only released after the peer is authenticated
- HKDF (RFC 5869) and AES-256-GCM, checked against official test vectors
- Forward secrecy — fresh ephemeral scalars per session
- Unit tests covering RFC vectors, wrong password/identity/context, tampering, malformed points and API misuse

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
./build.sh
```

This runs four steps automatically:
1. `conan install` — downloads and builds OpenSSL for your platform
2. `cmake` configure — generates build files with Conan's toolchain
3. `cmake --build` — compiles the library, CLI, and tests
4. `ctest` — runs all test suites

**Windows users:** run `build.sh` from Git Bash or WSL, or run the commands below in PowerShell. With the Visual Studio generator, binaries are placed in `build/Release/`.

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
cmake --build build --config Release -j4

# Test
ctest --test-dir build -C Release --output-on-failure
```

---

## Run

```bash
# Full handshake demo (Visual Studio: ./build/Release/spake2plus_cli.exe)
./build/spake2plus_cli

# Run all unit tests
ctest --test-dir build -C Release --output-on-failure
```

**Example output** (values change on every run):
```
=== SPAKE2+ Handshake Demo ===

Prover ID  : client@example.com
Verifier ID: oem-server.example.com
Password   : correct-horse-battery-staple

[Registration]
  w0 : 6b36fa87...
  L  : 04510fac...

[Prover => Verifier]
  pA : 04505509...

[Verifier => Prover]
  pB : 04255bbc...
  confirmV : 9f0006d2...

[Prover finalizes]
  Verifier confirmation: VALID
  confirmP : 1fb1636e...

[Verifier finalizes]
  Prover confirmation: VALID

[Shared Keys]
  Prover   key: 02203e1d...
  Verifier key: 02203e1d...
  Match: YES

[Encrypted message]
  ciphertext : 82bccf26...
  tag        : 32f2eea6...
  decrypted  : unlock vehicle

Handshake SUCCEEDED
```

---

## Usage

```cpp
#include "spake2plus.hpp"
#include "crypto/hkdf.hpp"   // crypto::random_bytes
using namespace spake2plus;

Context ctx;
ctx.curve      = Curve::P256;
ctx.hash       = Hash::SHA256;
ctx.context    = "my-app v1";            // bound into the transcript
ctx.idProver   = "client@example.com";
ctx.idVerifier = "server.example.com";

PbkdfParams pbkdf;
pbkdf.salt = crypto::random_bytes(16);   // store with the record

// Registration (once): the server stores salt, w0 and L
VerifierRecord record = deriveVerifierRecord(password, ctx.idProver, ctx.idVerifier,
                                             ctx.curve, pbkdf);

Prover   prover(ctx);    prover.init(password, pbkdf);
Verifier verifier(ctx);  verifier.init(record);

Bytes pA = prover.generateShare();                        // P -> V
Bytes pB = verifier.processShare(pA);                     // V -> P  (with confirmV)
if (!prover.processShare(pB, verifier.getConfirmation())) // P authenticates V
    abort();
if (!verifier.processConfirmation(prover.getConfirmation())) // V authenticates P
    abort();

Bytes key = prover.getSharedKey();   // == verifier.getSharedKey()
```

Invalid peer shares throw `std::invalid_argument`; calling steps out of order throws `std::logic_error`. `getSharedKey()` throws until the peer has been authenticated.

### Configuration file

Instead of hard-coding `Context`, a deployment can load it from a file
(see [`config/spake2plus.conf`](config/spake2plus.conf)):

```ini
context     = AcmeLock-Pairing v1        # required — bound into the transcript
id_prover   = device-0001                 # optional, often set per device at runtime
id_verifier = lock-server.acme.example    # optional
curve       = P-256                       # P-256 | P-384
hash        = SHA-256                     # SHA-256 | SHA-512
```

#### Options

| Key | Required | Default | Allowed values | Purpose |
|---|---|---|---|---|
| `context` | **yes** | — | any non-empty text | Application context string, mixed into the protocol transcript. Use a unique name per product and protocol version (e.g. `AcmeLock-Pairing v1`) so keys from different products or versions can never match. |
| `id_prover` | no | empty | any text | Identity of the prover (client / device), e.g. a serial number or user ID. Often left out of the file and set per device in code. |
| `id_verifier` | no | empty | any text | Identity of the verifier (server), e.g. its host name. |
| `curve` | no | `P-256` | `P-256`, `P-384` | Elliptic curve (RFC 9383 §4). |
| `hash` | no | `SHA-256` | `SHA-256`, `SHA-512` | Hash used for the transcript, HKDF and HMAC. |

`curve` and `hash` are case-insensitive and ignore `-` and `_`, so `P-256`,
`p256` and `P_256` are the same.

RFC 9383 recommends non-empty `id_prover` and `id_verifier` values to prevent
unknown key-share attacks. If either is empty in the file, set it in code before
starting a handshake.

The password and its scrypt settings (salt, N, r, p) are **not** part of the
config file; they are set in code through `PbkdfParams`.

#### Syntax

- One `key = value` per line; spaces around `=` are ignored.
- Lines starting with `#` or `;` are comments, and `#` or `;` after a value
  starts a trailing comment.
- Wrap a value in double quotes to keep leading/trailing spaces or to include
  `#` or `;`: `context = "Acme #1; v2"`.
- A value may contain `=`.
- Windows (CRLF) and Unix (LF) line endings both work.

#### Errors

Loading stops with an error naming the file and line if the file has:

- an unknown key (e.g. a typo such as `curv`),
- the same key twice,
- a line without `=`,
- an unsupported `curve` or `hash` value,
- a quoted value that is not closed, or text after the closing quote,
- no `context`, or an empty one.

#### Important

- **Prover and verifier must load identical values**, otherwise the handshake
  fails.
- Changing `context`, an identity or `hash` after deployment means devices on
  the old values can no longer connect to a server on the new ones.
- Changing `curve`, `id_prover` or `id_verifier` also requires registering
  again, because the stored verifier record (w0, L) is derived from the curve
  and both identities.

#### Loading it in code

```cpp
#include "config.hpp"
Context ctx = loadContextConfig("config/spake2plus.conf");
ctx.idProver = deviceSerial;   // fields can still be overridden in code
```

`loadContextConfig()` throws `std::runtime_error` if the file cannot be opened
or is invalid. The demo accepts a config path:
`spake2plus_cli config/spake2plus.conf`.

---

## Project Structure

```
spake2plus-cpp/
├── conanfile.txt             # Conan dependencies (OpenSSL)
├── CMakeLists.txt            # Build configuration
├── build.sh                  # One-command build + test
├── src/
│   ├── spake2plus.hpp        # Public API — Prover, Verifier, Context, registration
│   ├── config.hpp/.cpp       # Load Context from a config file
│   ├── spake2plus_detail.hpp # RFC 9383 Appendix A building blocks (used by the tests)
│   ├── spake2plus.cpp        # Handshake logic with inline RFC annotations
│   ├── main.cpp              # Demo CLI
│   └── crypto/
│       ├── types.hpp         # Bytes, Curve, Hash
│       ├── ecc.hpp / .cpp    # EC group operations, M/N constants (OpenSSL wrapper)
│       ├── hkdf.hpp / .cpp   # Hash, HMAC, HKDF, constant-time compare, length prefixing
│       ├── scrypt.hpp / .cpp # Password-based key derivation
│       └── aes_gcm.hpp / .cpp # AES-256-GCM encrypt / decrypt
└── tests/
    ├── test_framework.hpp    # Minimal CHECK framework (active in Release builds)
    ├── rfc9383_vectors.hpp   # RFC 9383 Appendix C test vectors
    ├── test_vectors.cpp      # Every protocol value checked against RFC 9383
    ├── test_spake2plus.cpp   # Handshakes, failures, tampering, API misuse
    ├── test_crypto.cpp       # EC arithmetic and point validation
    ├── test_hkdf.cpp         # RFC 5869 test vectors, SHA-2 known answers
    └── test_aes_gcm.cpp      # GCM known-answer test, tamper detection
```

---

## Security Notes

This implementation is for **educational and demonstration purposes**.
Before using in production:

- The M and N points are taken verbatim from RFC 9383 §4 — do not substitute your own
- Nonces for AES-GCM must never be reused under the same key
- Use a per-user random scrypt salt and store it with the verifier record; tune the scrypt parameters for your platform
- Identities should be non-empty to prevent unknown key-share attacks (RFC 9383 §3.3)
- Side-channel resistance of the underlying OpenSSL primitives should be audited for your platform

---

## References

- [RFC 9383 — SPAKE2+](https://datatracker.ietf.org/doc/html/rfc9383)
- [RFC 5869 — HKDF](https://datatracker.ietf.org/doc/html/rfc5869)
- [RFC 7914 — scrypt](https://datatracker.ietf.org/doc/html/rfc7914)
- [CCC Digital Key Specification](https://carconnectivity.org/digital-key/)
