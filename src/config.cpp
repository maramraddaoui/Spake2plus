#include "config.hpp"
#include <algorithm>
#include <cctype>
#include <fstream>
#include <set>
#include <stdexcept>

namespace spake2plus {

namespace {

std::string trim(const std::string& s) {
    const auto isSpace = [](unsigned char c) { return std::isspace(c) != 0; };
    auto begin = std::find_if_not(s.begin(), s.end(), isSpace);
    auto end   = std::find_if_not(s.rbegin(), s.rend(), isSpace).base();
    return begin < end ? std::string(begin, end) : std::string();
}

// Upper-case and drop '-' / '_' so "P-256", "p256" and "SHA_256" all match
std::string normalize(const std::string& s) {
    std::string out;
    for (unsigned char c : s)
        if (c != '-' && c != '_') out.push_back(static_cast<char>(std::toupper(c)));
    return out;
}

[[noreturn]] void fail(const std::string& source, int line, const std::string& what) {
    throw std::runtime_error(source + ":" + std::to_string(line) + ": " + what);
}

// Extract the value: either a double-quoted string (kept verbatim, may contain
// '#' or ';') followed by an optional comment, or bare text up to a comment.
std::string parseValue(const std::string& raw, const std::string& source, int line) {
    std::string v = trim(raw);
    if (!v.empty() && v.front() == '"') {
        const auto close = v.find('"', 1);
        if (close == std::string::npos) fail(source, line, "unterminated quoted value");
        const std::string rest = trim(v.substr(close + 1));
        if (!rest.empty() && rest.front() != '#' && rest.front() != ';')
            fail(source, line, "unexpected text after quoted value");
        return v.substr(1, close - 1);
    }
    const auto comment = v.find_first_of("#;");
    if (comment != std::string::npos) v = trim(v.substr(0, comment));
    return v;
}

} // namespace

Context parseContextConfig(std::istream& in, const std::string& source) {
    Context ctx;
    std::set<std::string> seen;
    std::string text;
    int lineNo = 0;

    while (std::getline(in, text)) {
        ++lineNo;
        if (!text.empty() && text.back() == '\r') text.pop_back();   // CRLF files
        const std::string line = trim(text);
        if (line.empty() || line.front() == '#' || line.front() == ';') continue;

        const auto eq = line.find('=');
        if (eq == std::string::npos) fail(source, lineNo, "expected 'key = value'");

        const std::string key   = trim(line.substr(0, eq));
        const std::string value = parseValue(line.substr(eq + 1), source, lineNo);
        if (key.empty()) fail(source, lineNo, "missing key before '='");
        if (!seen.insert(key).second) fail(source, lineNo, "duplicate key '" + key + "'");

        if (key == "context") {
            ctx.context = value;
        } else if (key == "id_prover") {
            ctx.idProver = value;
        } else if (key == "id_verifier") {
            ctx.idVerifier = value;
        } else if (key == "curve") {
            const std::string v = normalize(value);
            if      (v == "P256") ctx.curve = Curve::P256;
            else if (v == "P384") ctx.curve = Curve::P384;
            else fail(source, lineNo, "unsupported curve '" + value + "' (expected P-256 or P-384)");
        } else if (key == "hash") {
            const std::string v = normalize(value);
            if      (v == "SHA256") ctx.hash = Hash::SHA256;
            else if (v == "SHA512") ctx.hash = Hash::SHA512;
            else fail(source, lineNo, "unsupported hash '" + value + "' (expected SHA-256 or SHA-512)");
        } else {
            fail(source, lineNo, "unknown key '" + key + "'");
        }
    }
    if (in.bad()) throw std::runtime_error(source + ": read error");

    if (ctx.context.empty())
        throw std::runtime_error(source + ": 'context' is required and must not be empty");
    return ctx;
}

Context loadContextConfig(const std::string& path) {
    std::ifstream file(path);
    if (!file) throw std::runtime_error("cannot open config file '" + path + "'");
    return parseContextConfig(file, path);
}

} // namespace spake2plus
