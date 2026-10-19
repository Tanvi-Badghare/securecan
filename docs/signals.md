# Signal specification

Source of truth for the wire format. `tests/unit/test_codec.cpp` pins these bytes:
if you change this file you must change the tests deliberately.

* Classic CAN style: 11-bit ID, DLC 0..8, little-endian multi-byte signals.
* Encoding: clamp to range -> round to nearest raw step. Non-finite input encodes as 0.
* Decoding rejects (returns empty) on wrong ID, wrong DLC or any raw value outside the legal range. Reserved bytes are ignored.
* The last byte of each frame is a rolling 8-bit **liveness counter** (wraps 255 -> 0). It is NOT the security freshness counter (Milestone C).

| ID | Name | DLC | Period | Sender |
|---|---|---|---|---|
| 0x100 | BRAKE_STATUS | 4 | 10 ms | BrakeECU (node 2) |
| 0x110 | ENGINE_STATUS | 8 | 10 ms | EngineECU (node 1) |
| 0x120 | STEERING_STATUS | 4 | 10 ms | SteeringECU (node 3) |

Lower ID wins arbitration on a real bus; the simulator does not model arbitration.

## 0x100 BRAKE_STATUS

| Byte | Signal | Type | Scale | Range |
|---|---|---|---|---|
| 0-1 | brake_pressure | u16 | 0.1 bar | 0..200.0 |
| 2 | brake_on | u8 | - | 0 or 1 (other values rejected) |
| 3 | counter | u8 | - | 0..255 |

## 0x110 ENGINE_STATUS

| Byte | Signal | Type | Scale | Range |
|---|---|---|---|---|
| 0-1 | rpm | u16 | 1 rpm | 0..15000 |
| 2 | throttle | u8 | 0.5 % | 0..100 % (raw 0..200) |
| 3 | gear | u8 | - | 0 = neutral, 1..8 |
| 4-5 | speed | u16 | 0.01 km/h | 0..400 (raw 0..40000) |
| 6 | reserved | u8 | - | written as 0, ignored on decode |
| 7 | counter | u8 | - | 0..255 |

## 0x120 STEERING_STATUS

| Byte | Signal | Type | Scale | Range |
|---|---|---|---|---|
| 0-1 | steering_angle | i16 (two's complement) | 0.1 deg | -270.0..+270.0, positive = left |
| 2 | reserved | u8 | - | written as 0, ignored on decode |
| 3 | counter | u8 | - | 0..255 |

## Worked example

`ENGINE_STATUS` with rpm 12000, throttle 87.5 %, gear 7, speed 312.45 km/h, counter 9:
`E0 2E AF 07 0D 7A 00 09`.
