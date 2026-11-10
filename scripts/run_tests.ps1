# Build and run every test on Windows (PowerShell).
#   scripts\run_tests.ps1                 Release build, all tests
#   scripts\run_tests.ps1 -Config Debug
#   scripts\run_tests.ps1 -CtestArgs "-L","unit"
param(
    [string]$Config = "Release",
    [string[]]$CtestArgs = @()
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

cmake -S . -B build
if ($LASTEXITCODE -ne 0) { throw "configure failed" }
cmake --build build --config $Config --parallel
if ($LASTEXITCODE -ne 0) { throw "BUILD FAILED: do not trust ctest, it would run stale test executables" }
ctest --test-dir build -C $Config --output-on-failure -j 2 @CtestArgs
exit $LASTEXITCODE
