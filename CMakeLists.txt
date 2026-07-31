
cmake_minimum_required(VERSION 3.16)
project(spake2plus VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# OpenSSL — resolved by Conan's CMakeDeps generator
find_package(OpenSSL REQUIRED)

# ── Library ────────────────────────────────────────────────────────────────
add_library(spake2plus_lib
    src/spake2plus.cpp
    src/crypto/hkdf.cpp
    src/crypto/aes_gcm.cpp
    src/crypto/ecc.cpp
)

target_include_directories(spake2plus_lib PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(spake2plus_lib PUBLIC
    openssl::openssl
)

# ── CLI executable ─────────────────────────────────────────────────────────
add_executable(spake2plus_cli src/main.cpp)
target_link_libraries(spake2plus_cli PRIVATE spake2plus_lib)

# ── Tests ──────────────────────────────────────────────────────────────────
enable_testing()

find_package(GTest QUIET)  # provided by Conan if available

add_executable(test_spake2plus
    tests/test_spake2plus.cpp
    tests/test_hkdf.cpp
    tests/test_aes_gcm.cpp
)

target_include_directories(test_spake2plus PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(test_spake2plus PRIVATE spake2plus_lib)

if(GTest_FOUND)
    target_link_libraries(test_spake2plus PRIVATE GTest::gtest_main)
endif()

add_test(NAME SPAKE2PlusTests COMMAND test_spake2plus)

# ── Compile options ────────────────────────────────────────────────────────
target_compile_options(spake2plus_lib PRIVATE)
