// Loading spake2plus::Context from a configuration file
#include "test_framework.hpp"
#include "config.hpp"
#include <sstream>
#include <stdexcept>

using namespace spake2plus;

static Context parse(const std::string& text) {
    std::istringstream in(text);
    return parseContextConfig(in, "test.conf");
}

static std::string errorOf(const std::string& text) {
    try {
        parse(text);
    } catch (const std::runtime_error& e) {
        return e.what();
    }
    return "";
}

TEST_CASE(parses_all_keys) {
    Context ctx = parse(
        "# company configuration\n"
        "context     = AcmeLock-Pairing v1\n"
        "id_prover   = device-0001\n"
        "id_verifier = lock-server.acme.example\n"
        "curve       = P-384\n"
        "hash        = SHA-512\n");
    CHECK(ctx.context == "AcmeLock-Pairing v1");
    CHECK(ctx.idProver == "device-0001");
    CHECK(ctx.idVerifier == "lock-server.acme.example");
    CHECK(ctx.curve == Curve::P384);
    CHECK(ctx.hash == Hash::SHA512);
}

TEST_CASE(optional_keys_use_defaults) {
    Context ctx = parse("context = my-app v1\n");
    CHECK(ctx.context == "my-app v1");
    CHECK(ctx.idProver.empty());
    CHECK(ctx.idVerifier.empty());
    CHECK(ctx.curve == Curve::P256);
    CHECK(ctx.hash == Hash::SHA256);
}

TEST_CASE(comments_blank_lines_and_crlf) {
    Context ctx = parse(
        "\r\n"
        "; ini-style comment\r\n"
        "   # indented comment\r\n"
        "context = my-app v1   # trailing comment\r\n"
        "curve = p256 ; trailing comment\r\n");
    CHECK(ctx.context == "my-app v1");
    CHECK(ctx.curve == Curve::P256);
}

TEST_CASE(quoted_values_are_kept_verbatim) {
    Context ctx = parse(
        "context   = \"  app #1; v2  \"  # comment\n"
        "id_prover = \"\"\n");
    CHECK(ctx.context == "  app #1; v2  ");
    CHECK(ctx.idProver.empty());
}

TEST_CASE(value_may_contain_equals_sign) {
    Context ctx = parse("context = app=lock v1\n");
    CHECK(ctx.context == "app=lock v1");
}

TEST_CASE(algorithm_names_are_flexible) {
    CHECK(parse("context=x\ncurve=P384\n").curve == Curve::P384);
    CHECK(parse("context=x\ncurve=p_384\n").curve == Curve::P384);
    CHECK(parse("context=x\nhash=sha512\n").hash == Hash::SHA512);
    CHECK(parse("context=x\nhash=SHA_256\n").hash == Hash::SHA256);
}

TEST_CASE(context_is_required) {
    CHECK(errorOf("id_prover = a\n").find("'context' is required") != std::string::npos);
    CHECK(errorOf("context =\n").find("'context' is required") != std::string::npos);
    CHECK(errorOf("context = # only a comment\n").find("'context' is required") != std::string::npos);
    CHECK(errorOf("").find("'context' is required") != std::string::npos);
}

TEST_CASE(rejects_invalid_input_with_line_number) {
    CHECK(errorOf("context = x\ncontxt = y\n").find("test.conf:2: unknown key 'contxt'") != std::string::npos);
    CHECK(errorOf("context = x\ncontext = y\n").find("test.conf:2: duplicate key") != std::string::npos);
    CHECK(errorOf("context = x\njust text\n").find("test.conf:2: expected 'key = value'") != std::string::npos);
    CHECK(errorOf("= x\n").find("missing key") != std::string::npos);
    CHECK(errorOf("context = x\ncurve = P-521\n").find("unsupported curve") != std::string::npos);
    CHECK(errorOf("context = x\nhash = MD5\n").find("unsupported hash") != std::string::npos);
    CHECK(errorOf("context = \"open\n").find("unterminated") != std::string::npos);
    CHECK(errorOf("context = \"a\" b\n").find("unexpected text") != std::string::npos);
}

TEST_CASE(missing_file_throws) {
    CHECK_THROWS(loadContextConfig("does/not/exist.conf"), std::runtime_error);
}

TEST_CASE(example_config_file_loads) {
    Context ctx = loadContextConfig(SPAKE2PLUS_EXAMPLE_CONFIG);
    CHECK(!ctx.context.empty());
    CHECK(!ctx.idProver.empty());
    CHECK(!ctx.idVerifier.empty());
}

TEST_MAIN("Config file tests")
