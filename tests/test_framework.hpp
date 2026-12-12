#pragma once
// Minimal self-registering test framework.
//
// Unlike assert(), CHECK is never compiled out, so tests are just as strict in
// Release builds (where NDEBUG is defined) as in Debug builds.
#include <exception>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include "crypto/types.hpp"

namespace test {

struct Case {
    const char* name;
    void (*fn)();
};

inline std::vector<Case>& registry() { static std::vector<Case> r; return r; }
inline int& failedChecks() { static int n = 0; return n; }

struct Registrar {
    Registrar(const char* name, void (*fn)()) { registry().push_back({name, fn}); }
};

inline void reportFailure(const char* file, int line, const std::string& what) {
    ++failedChecks();
    std::cout << "\n      " << file << ":" << line << ": CHECK failed: " << what;
}

inline int runAll(const char* suite) {
    std::cout << "\n" << suite << "\n" << std::string(60, '-') << "\n";
    int failedCases = 0;
    for (const auto& c : registry()) {
        std::cout << "  " << c.name << " ... ";
        const int before = failedChecks();
        try {
            c.fn();
        } catch (const std::exception& e) {
            reportFailure(__FILE__, __LINE__, std::string("unexpected exception: ") + e.what());
        } catch (...) {
            reportFailure(__FILE__, __LINE__, "unexpected non-standard exception");
        }
        if (failedChecks() == before) {
            std::cout << "PASS\n";
        } else {
            std::cout << "\n  => FAIL\n";
            ++failedCases;
        }
    }
    std::cout << std::string(60, '-') << "\n"
              << (registry().size() - failedCases) << "/" << registry().size()
              << " tests passed\n";
    return failedCases == 0 ? 0 : 1;
}

inline spake2plus::Bytes fromHex(const std::string& hex) {
    spake2plus::Bytes out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return out;
}

inline std::string toHex(const spake2plus::Bytes& v) {
    std::ostringstream oss;
    for (auto b : v) oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    return oss.str();
}

} // namespace test

#define TEST_CASE(name)                                        \
    static void name();                                        \
    static const test::Registrar name##_registrar(#name, name); \
    static void name()

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) test::reportFailure(__FILE__, __LINE__, #cond);    \
    } while (0)

// Compare two byte strings, printing both in hex on mismatch
#define CHECK_BYTES(actual, expected)                                          \
    do {                                                                       \
        const spake2plus::Bytes a_ = (actual), e_ = (expected);                \
        if (a_ != e_)                                                          \
            test::reportFailure(__FILE__, __LINE__,                            \
                std::string(#actual) + "\n        got      " + test::toHex(a_) \
                + "\n        expected " + test::toHex(e_));                    \
    } while (0)

#define CHECK_THROWS(expr, ExceptionType)                                           \
    do {                                                                            \
        bool thrown_ = false;                                                       \
        try { (void)(expr); } catch (const ExceptionType&) { thrown_ = true; }      \
        if (!thrown_)                                                               \
            test::reportFailure(__FILE__, __LINE__,                                 \
                std::string(#expr) + " did not throw " #ExceptionType);             \
    } while (0)

#define TEST_MAIN(suite) \
    int main() { return test::runAll(suite); }
