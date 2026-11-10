# Build, run the demos and (if matplotlib is installed) draw the charts. PowerShell.
param([string]$Config = "Release")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

cmake -S . -B build -DSECURECAN_BUILD_TESTS=OFF
if ($LASTEXITCODE -ne 0) { throw "configure failed" }
cmake --build build --config $Config --parallel
if ($LASTEXITCODE -ne 0) { throw "build failed" }

$bin = "build\$Config\securecan.exe"
if (-not (Test-Path $bin)) { $bin = "build\securecan.exe" }

Write-Host "== 1. a clean lap (unsigned) =="
& $bin --out results\run.jsonl
Write-Host "`n== 2. the same lap, every frame signed and verified =="
& $bin --secure --out results\run_secure.jsonl
Write-Host "`n== 3. every attack against every defence =="
& $bin --evaluate --results-dir results
Write-Host "`n== 4. one scenario with traces for plotting =="
& $bin --scenario examples\replay_scenario.json --defence none --trace --results-dir results

python -c "import matplotlib" 2>$null
if ($LASTEXITCODE -eq 0) {
    python tools\plot_matrix.py results\attack_matrix.csv --out results\attack_matrix.png
    python tools\plot_trace.py results\trace_replay_none.csv --alerts results\alerts_replay_none.jsonl --out results\replay_none.png
} else {
    Write-Host "(matplotlib not installed: skipping charts. pip install matplotlib)"
}
