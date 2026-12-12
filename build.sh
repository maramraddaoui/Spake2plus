#!/bin/bash
set -e

echo "=== SPAKE2+ Build Script ==="
echo ""

# Check dependencies
command -v conan  >/dev/null 2>&1 || { echo "Error: conan not found. Run: pip install conan"; exit 1; }
command -v cmake  >/dev/null 2>&1 || { echo "Error: cmake not found. Install CMake >= 3.16"; exit 1; }

BUILD_TYPE=Release

# Step 1 — Install dependencies via Conan
echo "[1/4] Installing dependencies via Conan..."
conan install . --output-folder=build --build=missing -s build_type=$BUILD_TYPE

# Step 2 — Configure
echo "[2/4] Configuring with CMake..."
cmake -S . -B build -DCMAKE_BUILD_TYPE=$BUILD_TYPE -DCMAKE_TOOLCHAIN_FILE=build/conan_toolchain.cmake

# Step 3 — Build (--config is needed by multi-config generators such as Visual Studio)
echo "[3/4] Building..."
cmake --build build --config $BUILD_TYPE -j "$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"

# Step 4 — Test
echo "[4/4] Running tests..."
ctest --test-dir build -C $BUILD_TYPE --output-on-failure

echo ""
echo "Build complete."
echo "  Run demo  : ./build/spake2plus_cli   (Visual Studio: ./build/$BUILD_TYPE/spake2plus_cli.exe)"
echo "  Run tests : ctest --test-dir build -C $BUILD_TYPE --output-on-failure"
