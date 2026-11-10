# Threat model

## Assets

Integrity and freshness of safety-relevant signals (brake pressure, throttle, speed, steering) and the
availability of the bus.

## Attacker

| Can | Cannot |
|---|---|
| Transmit any valid frame at any time (a compromised ECU, or a device on a diagnostic port) | Remove or alter another node's frame already on the bus |
| Read every frame on the bus, trailers included | Extract keys from an ECU it has not taken (key theft is modelled explicitly, one key at a time) |
| Record frames and replay them verbatim | Break HMAC-SHA256 beyond guessing a truncated tag |
| Flood the bus with high-priority frames | Change what a genuine ECU computes (except the insider scenario, where the ECU itself lies) |

## Out of scope

Key extraction and side channels, firmware tampering, physical bus attacks (cutting, shorting), wireless links,
real F1 team infrastructure, key provisioning and rotation, clock synchronisation between sender and receiver.

## Scenarios (`securecan --evaluate`)

| Scenario | What the attacker does | Needs |
|---|---|---|
| `injection` | forged ENGINE_STATUS (speed 0) at 100 Hz, no trailer | nothing |
| `spoof_blind_mac` | forged BRAKE_STATUS "brakes off" during 150 bar braking, with a random MAC | sniffing (for counters) |
| `replay` | genuine engine frames recorded at 2-3 s, resent verbatim from 6.2 s | sniffing |
| `flood` | ID 0x000 at 10 000 frames/s for 2 s | nothing |
| `stolen_engine_key` | forges BRAKE frames signed with the one key it stole (the ENGINE key) | sniffing + one key |
| `insider_lie` | the engine ECU itself reports speed up to 40 % low, correctly signed, changing slowly | a compromised ECU |

Ground truth for scoring is `Message::sender`. Receivers and detectors never read it (tests enforce this).
