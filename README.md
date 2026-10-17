# SecureCAN / ECU Guardian

A real-time adversarial vehicle bus security simulator. Companion project to
PitCrypt-F1: PitCrypt secures telemetry *leaving* the car; SecureCAN secures
the internal ECU-to-ECU bus *inside* it.

## Day 1 status

- In-process, thread-safe broadcast `Bus` (stands in for the physical CAN wire)
- `ECU` base class: each ECU runs its own thread, ticks on a fixed period
- `EngineECU` — publishes rpm / speed / throttle on a simulated straight
- `BrakeECU` — publishes brake pressure, deliberately correlated with
  EngineECU's cycle (0 while accelerating, spikes while braking) — this
  coupling is what the cross-state anomaly detector will check later

Not yet implemented: authentication (HMAC/nonce), attack engine, detection
engine, dashboard. Those land in later phases per the project plan.

## Build

\`\`\`bash
mkdir build && cd build
cmake ..
cmake --build .
\`\`\`

## Run

\`\`\`bash
./securecan
\`\`\`

README.md outline
Use these headings in this order.

1. Project overview — what SecureCAN simulates and the problem it explores.
2. Scope and limitations — software simulation, not validated automotive hardware or a production CAN security stack.
3. Architecture — bus → ECUs → telemetry → detection/security → logs.
4. Features — only implemented and tested features, clearly labelled by status.
5. Build requirements — supported C++ standard, CMake version, compiler, and dependencies.
6. Build and run — exact commands tested from a clean checkout.
7. Run tests — exact command and expected test-suite behaviour.
8. Demo scenarios — normal operation, invalid telemetry, replay/injection when implemented.
9. Benchmark methodology — workload, machine/compiler, repetitions, metrics, and limitations.
10. Data provenance — source, permitted use, processing, and attribution for any telemetry.
11. Security and threat model — what is protected and what remains out of scope.
12. Roadmap and licence — completed, planned, and deferred work.