#pragma once
// Loading protocol parameters (spake2plus::Context) from a configuration file,
// so a deployment can set its own context string, identities and ciphersuite
// without recompiling.
//
// File format — one `key = value` per line:
//
//   # Comments start with '#' or ';'
//   context     = AcmeLock-Pairing v1
//   id_verifier = lock-server.acme.example
//   id_prover   = "device-0001"     # quotes keep leading/trailing spaces
//   curve       = P-256              # P-256 | P-384
//   hash        = SHA-256            # SHA-256 | SHA-512
//
// Keys:
//   context      required, non-empty — application/protocol name and version,
//                bound into the transcript
//   id_prover    optional (default empty) — often set per device at runtime
//   id_verifier  optional (default empty)
//   curve        optional (default P-256)
//   hash         optional (default SHA-256)
//
// Unknown keys, duplicate keys, malformed lines and invalid values are
// rejected with std::runtime_error naming the line, so a typo cannot silently
// fall back to a default. Both parties must load identical values.
#include <istream>
#include <string>
#include "spake2plus.hpp"

namespace spake2plus {

// Parse a configuration from a stream. `source` names it in error messages.
Context parseContextConfig(std::istream& in, const std::string& source = "<config>");

// Load a configuration file. Throws std::runtime_error if it cannot be opened
// or is invalid.
Context loadContextConfig(const std::string& path);

} // namespace spake2plus
