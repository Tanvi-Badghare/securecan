# Security design

What is protected, how, what it costs, and what it does **not** do. Implemented in
`include/securecan/security/`; behaviour pinned by `tests/unit/test_authenticator.cpp` and friends.

## 1. Secured frame (CAN-FD-style)

A classic CAN frame carries 8 data bytes. A freshness counter plus a MAC do not fit beside them,
so a secured frame carries an extra **8-byte trailer** and is modelled as CAN-FD-style. The data
bytes are unchanged, so consumers that ignore the trailer keep working.

| Part | Size | Notes |
|---|---|---|
| ID, DLC, data | as before | `docs/signals.md` |
| Freshness counter | 4 bytes | per CAN ID, starts at 1, never wraps |
| MAC | 4 bytes | first 4 bytes of HMAC-SHA256 (truncated) |

On the bus a secured frame is a `Message` whose `auth` field is set. `SecureFrame` is the type-safe
form the `Authenticator` signs and verifies.

## 2. What the MAC covers

```
[0]      version, 0x01
[1..4]   CAN ID, little-endian
[5]      DLC
[6..6+n) the first DLC data bytes
[..+4)   freshness counter, little-endian
```

* **ID covered:** a valid tag cannot be moved onto a different signal.
* **DLC covered:** a frame cannot be silently truncated or extended.
* **Counter covered:** the tag is tied to one moment, so a replayed frame cannot be re-labelled as new.
* **Not covered:** the timestamp (the bus assigns it on arrival) and `sender` (does not exist on a real wire).

## 3. Verification order (fixed, and tested)

1. Key lookup: no key for the ID -> `NoKey`.
2. MAC, compared in constant time: mismatch -> `BadMac`. **The counter state is not touched.**
3. Freshness: counter must be greater than the last accepted one and at most `max_forward_jump`
   ahead -> otherwise `Replay` / `CounterJump`. Only now is the counter recorded.

Why MAC before freshness: if freshness were updated first, an attacker with no key could send a
forged frame with a huge counter and make every genuine frame look old. A test pins this.

## 4. Freshness (`ReplayGuard`)

A counter is fresh iff `last < counter <= last + max_forward_jump` (default 1000), with `last = 0`
at the start of a session. "Strictly greater" defeats replay. The jump bound tolerates genuinely
lost frames but stops a key-holder burning counter space; it also bounds the first frame, so a frame
recorded deep into an earlier session cannot slip in as "first". The sender refuses to sign when its
32-bit counter space is exhausted (at 100 frames/s that takes over a year; the key must be rotated first).

## 5. Keys

| Design | One key compromised lets the attacker forge... | In the evaluation |
|---|---|---|
| Per-ID keys (`PerIdKeyProvider`, derived from a master with HMAC) | only that ID | `stolen_engine_key` under `auth/per-id`: 0 of 80 forgeries accepted |
| One shared key (`SharedKeyProvider`) | **every** ID | same scenario under `auth/shared`: 80 of 80 accepted, and the genuine ECU is locked out |

An ECU's signer is built from a `RestrictedKeyProvider`: it holds only its own ID's key and cannot sign for another.

## 6. Cost

| Item | Plain | Secured |
|---|---|---|
| Engine frame (8 data bytes) | 111 bits | 175 bits |
| Brake / steering frame (4 data bytes) | 79 bits | 143 bits |
| One 10 ms window, all three ECUs | 269 bits (5.4 % of a 500 kbit/s bus) | 461 bits (9.2 %) |

(47 bits of frame overhead, no bit stuffing: optimistic.) Genuine traffic is never starved by the
overhead in the evaluated scenarios.

## 7. Forgery by guessing

A 4-byte tag is guessed with probability 2^-32 per attempt. Mean attempts to succeed: about 4.3 billion,
which is roughly 1.4 years at 100 frames/s and about 12 days at 4 000 frames/s. A unit test sends 200 000
random tags and accepts none; that is a sanity check, not a proof. Every failed guess is counted as
`BadMac`, so a guessing campaign is visible as a burst (alerting on it is future work).
Longer tags cost bus time; real systems choose the length per message criticality.

## 8. What authentication does NOT do

* **Availability.** A flood is rejected frame by frame, but it has already consumed the bus. Result: 600 of
  600 genuine frames lost in the evaluation, under every defence.
* **A lying signer.** An ECU that holds its key and reports false values signs the lie correctly
  (`insider_lie`). Only physical-plausibility checks can notice, and only when the lie is large enough.
* **Receiver-side forgery.** HMAC is symmetric: every node that can verify an ID's tag could also forge it.
  Fixing that needs asymmetric signatures or delayed-key-disclosure schemes (TESLA), which are out of scope.
* **Confidentiality.** Frames are not encrypted. Telemetry on the bus is readable, by design.

## 9. Implementation note

SHA-256 and HMAC are implemented in `Hmac.cpp` so the project builds with no dependencies. They are checked
against the NIST and RFC 4231 vectors and 1 400+ random cases against Python's `hashlib`/`hmac`, but this is
educational code: use a vetted library (OpenSSL, libsodium) or an HSM for anything real. Keys in the demo come
from a public seed (`key_from_seed`) and are **not secret**.
