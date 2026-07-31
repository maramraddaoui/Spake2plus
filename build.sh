#!/bin/bash
set -e

echo "=== SPAKE2+ Build Script ==="
echo ""

# Check dependencies
command -v conan  >/dev/null 2>&1 || { echo "Error: conan not found. Run: pip install conan"; exit 1; }
command -v cmake  >/dev/null 2>&1 || { echo "Error: cmake not found. Install CMake >= 3.16"; exit 1; }

# Step 1 — Install dependencies via Conan
echo "[1/3] Installing dependencies via Conan..."
conan install . --output-folder=build --build=missing -s build_type=Release 

# Step 2 — Configure
echo "[2/3] Configuring with CMake..."
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE=build/conan_toolchain.cmake

# Step 3 — Build
echo "[3/3] Building..."
cmake --build build -j$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)

echo ""
echo "Build complete."
echo "  Run demo  : ./build/spake2plus_cli"
echo "  Run tests : cd build && ctest --output-on-failure"
