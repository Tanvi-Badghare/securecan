# SecureCAN

A CAN-bus simulator driven by F1-style telemetry, with **attacks**, **detection** and **message authentication**,
and an evaluation that measures what each defence actually buys.

It simulates three ECUs (engine, brake, steering) broadcasting on a shared bus, replays a lap (built-in demo, or real
public F1 data via FastF1), and lets you attack it: injection, spoofing, replay, flooding, a stolen key, and a lying
insider. Then it asks, for every attack against every defence: *did the consumer believe the forgery, were genuine
frames lost, how fast was it noticed, and how wrong was its picture of the car?*

> **The finding:** no single defence covers every attack. Authentication stops forgery and replay; it does nothing
> against flooding or a signer that lies. Detection notices both, but cannot prevent them.

![Every attack against every defence](docs/img/attack_matrix.png)

| Attack | No defence | Authentication (per-ID keys) | Detector |
|---|---|---|---|
| Injection (forged speed) | believed (speed off by 290 km/h) | **rejected** | flagged in the same frame period |
| Blind spoof ("brakes off") | believed (brake off by 150 bar) | **rejected** (bad MAC) | flagged immediately |
| Replay (valid MACs, old counters) | believed | **rejected** (replay) | flagged immediately |
| Stolen key, forging another ID | believed | **contained** by per-ID keys (a shared key is not) | flagged |
| Flood | 600 of 600 genuine frames starved | **still starved** | flagged immediately |
| Insider lie (signed, slow) | believed | **believed** | flagged after 660 ms, not prevented |

Numbers are exact and reproducible (`securecan --evaluate`); see `docs/results.md`, and `docs/limitations.md`
before quoting any of them.

## Build and run

Requires CMake 3.20+ and a C++17 compiler. GoogleTest is found if installed, else downloaded once.

```powershell
# Windows (PowerShell)
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure        # 353 tests
build\Release\securecan.exe --evaluate                       # the attack x defence matrix
```

```bash
# Linux / macOS / WSL
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
ctest --test-dir build --output-on-failure -j 2
./build/securecan --evaluate
```

or `scripts/run_tests.sh`, `scripts/run_demo.sh` (and `.ps1` equivalents). Presets for Debug, Release, strict
warnings and sanitizers are in `CMakePresets.json`.

## What you can run

```
securecan                                   a clean lap -> results/run.jsonl (4 203 frames, reproducible)
securecan --secure                          the same lap, every frame signed and verified
securecan --evaluate                        every attack x every defence -> results/attack_matrix.csv
securecan --scenario examples/replay_scenario.json --trace      one scenario, with traces for plotting
securecan --csv data/sample_lap.csv         replay a telemetry CSV instead of the demo lap
securecan --mode live --duration 2          real threads instead of the deterministic clock
```

Attacks are data: copy a file from `examples/`, edit it, run it. Unknown keys and bad values are errors that name the
exact place (`attacks[1].frame.gear: 9 is out of range [0, 8]`).

```
python tools/plot_matrix.py results/attack_matrix.csv
python tools/plot_trace.py results/trace_replay_none.csv --alerts results/alerts_replay_none.jsonl
python tools/fetch_telemetry.py 2024 Monza Q data/monza.csv     # real lap, needs: pip install fastf1 pandas
```

## How it is built

```
include/securecan/
  bus/        Message, Bus, SignalCodec, JsonLogger         (depends on nothing)
  sim/        StateSource, TableSource, TelemetryReplay, DemoScenario, BusLoadModel
  security/   Hmac, KeyProvider, SecureFrame, ReplayGuard, Authenticator, SecureReceiver
  ecu/        ECU, EngineECU, BrakeECU, SteeringECU
  detection/  Detector, Rule, SignalRangeRule, CrossSignalRule
  attack/     AttackerNode, Injection, ReplayAttack, Flood, Scenario, ScenarioFile
  util/       Json
docs/   architecture, signals, security_design, threat_model, detection_rules, results, limitations, test_plan
```

`ecu`, `detection` and `security` never depend on `attack`, and `detection`/`security` know only the bus. That is
enforced by a test, not just stated (`docs/architecture.md`).

## What this is not

* Not a model of any real F1 car or team network. The bus is an in-process model; there is no bit-level arbitration,
  no error frames, no bus-off.
* Not production cryptography. SHA-256/HMAC are implemented here so the project has no dependencies, and are verified
  against NIST/RFC vectors and Python, but use a vetted library for anything real. Demo keys come from a public seed.
* Not calibrated on real laps. Brake pressure and steering are derived or synthetic (`docs/DATA_PROVENANCE.md`);
  detection thresholds are starting values; the evaluation uses one synthetic lap.
* Not a claim that authenticated CAN is secure. The 4-byte tag is a bus-time trade-off, HMAC is symmetric (a verifier
  could also forge), and key provisioning is out of scope.

## Tests

353 tests: 299 unit, 53 integration, 1 layering check. The cryptography is checked against NIST and RFC 4231 vectors and
against Python's `hashlib`/`hmac`; the evaluation table is asserted cell by cell; the code is clean under
AddressSanitizer, UBSan and ThreadSanitizer. See `docs/test_plan.md`, including its list of known gaps.

MIT licence.