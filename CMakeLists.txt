cmake_minimum_required(VERSION 3.16)
project(spake2plus VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# OpenSSL >= 3.0 — resolved by Conan's CMakeDeps generator, or by CMake's
# FindOpenSSL module for a system installation
find_package(OpenSSL 3.0 REQUIRED)

# ── Compile options ────────────────────────────────────────────────────────
add_library(spake2plus_warnings INTERFACE)
if(MSVC)
    target_compile_options(spake2plus_warnings INTERFACE /W4 /permissive- /utf-8)
else()
    target_compile_options(spake2plus_warnings INTERFACE -Wall -Wextra -Wpedantic)
endif()

# ── Library ────────────────────────────────────────────────────────────────
add_library(spake2plus_lib
    src/spake2plus.cpp
    src/config.cpp
    src/crypto/hkdf.cpp
    src/crypto/scrypt.cpp
    src/crypto/aes_gcm.cpp
    src/crypto/ecc.cpp
)

target_include_directories(spake2plus_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(spake2plus_lib
    PUBLIC  OpenSSL::Crypto
    PRIVATE spake2plus_warnings
)

# ── CLI executable ─────────────────────────────────────────────────────────
add_executable(spake2plus_cli src/main.cpp)
target_link_libraries(spake2plus_cli PRIVATE spake2plus_lib spake2plus_warnings)

# ── Tests ──────────────────────────────────────────────────────────────────
# Each suite is its own executable and CTest test. The suites use their own
# CHECK macros (tests/test_framework.hpp), which stay active in Release builds.
enable_testing()

foreach(suite test_hkdf test_aes_gcm test_crypto test_vectors test_spake2plus test_config)
    add_executable(${suite} tests/${suite}.cpp)
    target_link_libraries(${suite} PRIVATE spake2plus_lib spake2plus_warnings)
    add_test(NAME ${suite} COMMAND ${suite})
endforeach()

# The config suite also checks that the shipped example file parses
target_compile_definitions(test_config PRIVATE
    SPAKE2PLUS_EXAMPLE_CONFIG="${CMAKE_CURRENT_SOURCE_DIR}/config/spake2plus.conf")
