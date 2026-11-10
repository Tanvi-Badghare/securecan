# Data policy

## What is in this repository

| File | What it is |
|---|---|
| data/sample_lap.csv | Synthetic. The built-in demo lap sampled at 10 Hz. Not real telemetry. |
| tests/fixtures/test_telemetry.csv | Twelve hand-written rows used by the tests. |

No real Formula 1 data is committed. Downloaded laps are git-ignored (the data/ folder, except the files above).

## Real telemetry

tools/fetch_telemetry.py can export a lap through the FastF1 library, which reads publicly available timing data.
You are responsible for following FastF1's documentation and the terms under which that data is published. Do not
commit or redistribute downloaded laps.

## What is derived or invented

Brake pressure and steering angle are not in the public feed. SecureCAN derives them from the car's path and
deceleration, or invents them in the demo lap. See DATA_PROVENANCE.md for the exact method and which channels are
raw, derived or synthetic.

## No connection to any team or series

This is an independent educational project. It is not affiliated with Formula 1, the FIA or any team, and it
contains no proprietary data or code.