# Test plan

353 tests in three layers, all deterministic except where noted. Counts are from the source, not estimated.

| Layer | Tests | What it proves |
|---|---|---|
| Unit | 299 (22 files) | Each component behaves to its specification, including every error path. |
| Integration | 53 (5 files) | Whole laps through real ECUs, bus, detector, authenticator and attacker; the claims in `results.md`. |
| Lint | 1 | `tools/check_layering.py`: the dependency rules in `architecture.md`. |

## What each layer guards

**Wire format.** `test_codec` pins the exact bytes of each frame to `docs/signals.md`. If the format changes,
a test fails on purpose. `test_secure_frame` pins the exact bytes the MAC covers.

**Cryptography.** SHA-256 and HMAC are checked against the NIST vectors, the RFC 4231 vectors, padding-boundary
lengths, and every incremental-update split. Golden MACs and derived keys were produced by Python's
`hashlib`/`hmac`, an independent implementation. A further 1 400 random cases were compared offline.

**Security properties** (each is one named test):
* a tampered byte of data, DLC, counter or MAC is rejected (`Authenticator.*Tamper*`, `AnyChangedByte...`)
* a valid tag cannot be moved to another ID
* a replayed frame is rejected even though its MAC is valid
* a forged frame with a huge counter cannot lock the real sender out (MAC is checked before freshness)
* the counter space never wraps
* one stolen per-ID key cannot forge another ID; one shared key can
* the receiver's verdict never depends on `sender`

**Detection.** Every threshold is tested on both sides of the limit. The clean lap, its replay, and live threaded
traffic must raise **zero** alerts (false-positive guard). Known blind spots are pinned as tests too
(`DetectionLimits`), so they cannot be forgotten.

**Scenarios.** `test_attack_scenarios` asserts the results table cell by cell. `test_scenario_files` runs every
file in `examples/` and requires numbers identical to the built-in scenario under all five defences.
`test_run_trace` checks that tracing changes nothing and that a defended consumer's picture equals the truth.

## Running

```
ctest --test-dir build -C Debug --output-on-failure            # all
ctest --test-dir build -C Debug -L unit                        # 299
ctest --test-dir build -C Debug -L integration                 # 53
ctest --test-dir build -C Debug -L lint                        # layering
ctest --test-dir build -C Debug -R Authenticator               # by name
```

Each test is its own process, so the attack-scenario tests compute only the matrix cells they need (a shared
full matrix would be rebuilt by every test). Sanitizer and strict-warning builds: `CMakePresets.json`, CI job
`sanitizers` and `strict`.

## Known gaps (honest list)

* **No coverage measurement yet.** Counts are of tests, not of lines exercised.
* **Timing-dependent tests** (`ECULifecycle.*`, live-thread detection) use loose bounds. They are the only tests
  that can flake on a very slow machine.
* **Real F1 data is untested.** `tools/fetch_telemetry.py` has only been syntax-checked; derived steering and brake
  pressure are validated only by a round trip through the synthetic demo lap.
* **One lap.** Detection thresholds are starting values, not calibrated on real laps.
* **The Python tools have no automated tests.** They are exercised by running them (CI job `evaluate`).
* **No fuzzing** of the JSON reader or the frame decoders beyond hand-written malformed inputs.
* **Compilers.** Developed against GCC 13 (strict warnings, sanitizers) and confirmed on MSVC; Clang and AppleClang
  are exercised by CI only.
