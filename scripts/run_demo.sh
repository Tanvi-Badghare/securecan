#!/usr/bin/env bash
# Build, then run the three demos and (if matplotlib is installed) draw the charts.
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD_TYPE="${BUILD_TYPE:-Release}"
cmake -S . -B build -DCMAKE_BUILD_TYPE="$BUILD_TYPE" -DSECURECAN_BUILD_TESTS=OFF
cmake --build build --config "$BUILD_TYPE" --parallel

BIN=build/securecan
[ -x "$BIN" ] || BIN="build/$BUILD_TYPE/securecan"

echo "== 1. a clean lap (unsigned) =="
"$BIN" --out results/run.jsonl
echo
echo "== 2. the same lap, every frame signed and verified =="
"$BIN" --secure --out results/run_secure.jsonl
echo
echo "== 3. every attack against every defence =="
"$BIN" --evaluate --results-dir results
echo
echo "== 4. one scenario with traces for plotting =="
"$BIN" --scenario examples/replay_scenario.json --defence none --trace --results-dir results

if python3 -c "import matplotlib" 2>/dev/null; then
  python3 tools/plot_matrix.py results/attack_matrix.csv --out results/attack_matrix.png
  python3 tools/plot_trace.py results/trace_replay_none.csv --alerts results/alerts_replay_none.jsonl \
          --out results/replay_none.png
else
  echo "(matplotlib not installed: skipping charts. pip install matplotlib)"
fi
