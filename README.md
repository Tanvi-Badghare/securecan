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