# Architecture

## The idea

SecureCAN models a car's internal network in software so that attacks and defences can be measured, not
asserted. Everything is built around one rule: **the simulated system, the defences and the attacker are
separate things that only meet on the bus.**

```
        StateSource  ── one world state: speed, rpm, throttle, brake, steering, position ──┐
        (demo lap | CSV replay)                                                            │
                                                                                            ▼
   EngineECU   BrakeECU   SteeringECU      each ECU reads its slice, encodes it to a frame, optionally SIGNS it
        │          │           │
        └──────────┴───────────┴──►  BusLoadModel  (capacity + priority arbitration; floods bite here)
                                          │
   AttackerNode ──(inject / replay / flood)┘
                                          ▼
   ╔═════════════════════════════════ Bus (broadcast, stamps arrival time) ═════════════════════════╗
   ╚═══╤══════════════════╤══════════════════════════╤═══════════════════════════╤═════════════════╝
       │                  │                          │                           │
   JsonLogger         Detector                 SecureReceiver                 AttackerNode (sniffing)
   (JSONL log)   (range + cross-signal)     (MAC + freshness) ──► consumer     (records frames)
                          │                          │
                       alerts                  accepted frames only
```

The **consumer** (whatever acts on speed and brake data) believes only what it accepts. The evaluation measures
how wrong its picture of the car becomes (`max-dV`, `max-dP`) under each attack and each defence.

## Modules and who may depend on whom

This table is generated from the actual `#include` lines and enforced by `tools/check_layering.py`
(a ctest test named `layering`, label `lint`).

| Module | Contains | May depend on |
|---|---|---|
| `util` | `Json` (strict reader for scenario files) | nothing |
| `bus` | `Message`, `MessageId`, `Bus`, `SignalCodec`, `JsonLogger` | nothing |
| `sim` | `VehicleState`, `StateSource`, `TableSource`, `DemoScenario`, `TelemetryReplay`, `BusLoadModel` | `bus` |
| `security` | `Hmac`, `KeyProvider`, `SecureFrame`, `ReplayGuard`, `Authenticator`, `SecureReceiver` | `bus` |
| `ecu` | `ECU`, `EngineECU`, `BrakeECU`, `SteeringECU` | `bus`, `security`, `sim` |
| `detection` | `Alert`, `Rule`, `Sustained`, `Detector`, `SignalRangeRule`, `CrossSignalRule` | `bus` |
| `attack` | `AttackerNode`, `Injection`, `ReplayAttack`, `Flood`, and the scenario harness (`Scenario`, `ScenarioFile`) | everything above |

Two consequences worth stating in an interview:

* **Nothing depends on `attack`.** No ECU, detector or authenticator can see an attacker, so a defence cannot
  accidentally "know" it is under attack.
* **`detection` and `security` know only the bus.** They work on frames, as a real receiver would, and cannot
  lean on simulator internals. Neither reads `Message::sender` (tests enforce this: the same traffic with the
  sender field scrambled gives identical verdicts and alerts).

`Message::sender` exists only as **ground truth** for the evaluation harness, to label which frames were forgeries.

## Time

* The `Bus` owns the clock and stamps every frame on arrival; a sender cannot choose its timestamp.
* The clock is injectable. **Live mode** uses a monotonic wall clock and one thread per ECU. **Deterministic
  mode** uses a manual clock and `ECU::tick_once(t)`: no threads, no sleeping, identical output on every run.
  Tests, the evaluation and the demo use deterministic mode.
* Scenario time is bus time. ECUs read `StateSource::at(bus_time)`.

## Threading

Handlers run on the publisher's thread, outside the bus lock, so a handler may publish or unsubscribe without
deadlock. A throwing handler or tick is caught and counted, never propagated. The lifetime rule: create logger,
receiver and detector **before** the ECUs, so they are destroyed **after** them. Everything shared
(`Detector`, `Authenticator`, `ReplayGuard`, `BusLoadModel`) is internally synchronised and runs clean under
ThreadSanitizer.

## Secured frames

A secured frame is a normal frame plus an 8-byte trailer (4-byte counter, 4-byte truncated HMAC-SHA256),
modelled as CAN-FD-style. See `security_design.md` for exactly what is signed and in which order it is checked.

## Extending it

| To add | Do this |
|---|---|
| A signal / ECU | Add its ID and layout to `docs/signals.md`, `MessageId.hpp` and `SignalCodec.hpp`; copy `SteeringECU` (read a slice of `VehicleState`, `encode`, `send`); add codec and ECU tests. |
| A detection rule | Implement `Rule` (use only id, dlc, data, timestamp; never `sender`); add it in `main`/`Scenario.cpp`; test with and without the attack, and on the clean lap (it must stay silent). |
| An attack | Implement `Attack::tick`; add a factory to `ScenarioFile.cpp` and `standard_scenarios()`; the matrix and CSV pick it up. |
| A scenario | Copy a file in `examples/`; run `securecan --scenario file.json`. |
| A module | Add it to `ALLOWED` in `tools/check_layering.py` with its rules, or the layering test fails. |

## What the architecture deliberately leaves out

Bit-level arbitration, error frames and bus-off; key provisioning and rotation; multiple buses and gateways.
See `limitations.md`.
