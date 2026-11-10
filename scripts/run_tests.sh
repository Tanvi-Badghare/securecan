#!/usr/bin/env bash
# Build and run every test (Linux, macOS, WSL, Git Bash).
#   scripts/run_tests.sh              Release build, all tests
#   BUILD_TYPE=Debug scripts/run_tests.sh
#   scripts/run_tests.sh -L unit      extra arguments go to ctest (labels: unit, integration, lint)
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_TYPE="${BUILD_TYPE:-Release}"
cmake -S . -B build -DCMAKE_BUILD_TYPE="$BUILD_TYPE"
cmake --build build --config "$BUILD_TYPE" --parallel
ctest --test-dir build -C "$BUILD_TYPE" --output-on-failure -j 2 "$@"
