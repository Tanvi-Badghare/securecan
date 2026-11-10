# Limitations

Read this before quoting any number from this project.

## Fidelity

* The bus is an in-process model. No bit-level arbitration, error frames, bus-off or bit stuffing.
* The bus-load model admits frames by priority within a fixed bit budget per 10 ms window and **drops** losers
  instead of retrying. It ignores stuffing (optimistic), so real flood damage would be somewhat worse.
* A secured frame (8 data bytes + 8-byte trailer) is CAN-FD-style, not classic CAN.

## Data

* Brake pressure and steering angle are derived or synthetic (`docs/DATA_PROVENANCE.md`).
* Evaluation uses one synthetic 14 s lap. Detection thresholds are starting values, not calibrated on real laps.

## Security

* SHA-256/HMAC are an educational implementation. Demo keys come from a public seed and are not secret.
* Key provisioning, rotation, counter persistence across power cycles and sender/receiver session synchronisation are out of scope. The design assumes both sides start a session at counter 0.
* HMAC is symmetric: any node that can verify an ID can forge it.
* Authentication does not give availability (flood) and cannot detect a signer that lies (insider).
* The 4-byte tag is a trade-off for bus time; longer is stronger and costs bits.
* A forger that wins the counter race can lock the genuine sender out. Per-ID keys prevent a thief using one ID's key on another, not a thief of the right ID's key.

## Detection

* Slow, small lies stay under every threshold (`DetectionLimits` tests).
* Replays are caught by the detector only while the genuine ECU is still transmitting.
* The speed/rpm/gear check needs a gear-ratio table; only the demo lap has one built in.

## Method

* Runs are deterministic and single-threaded. Live (threaded) behaviour is smoke-tested, not benchmarked.
* There is no statistical evaluation (no repeated randomised trials); the scenarios are scripted.
