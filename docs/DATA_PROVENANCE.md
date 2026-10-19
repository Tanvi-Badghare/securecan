# Data provenance

Every channel the simulator transmits is exactly one of: **raw** (measured, then
resampled), **derived** (computed from raw data with a stated model) or **synthetic**
(invented). Never describe a derived or synthetic channel as measured.

## Replay mode (`--csv`)

| Channel | Status | How it gets its value |
|---|---|---|
| speed, rpm, throttle, gear | Raw | From the CSV; clamped to codec range; linearly interpolated between samples (gear: held) |
| brake on/off | Raw | From the CSV; held between samples |
| x, y position | Raw | From the CSV (unit scale set at export time) |
| steering angle | **Derived** | Smoothed x/y path -> heading -> yaw rate -> curvature (yaw rate / speed, speed floored at `min_speed_mps`) -> road-wheel angle `atan(wheelbase * curvature)` -> steering wheel via `steering_ratio`; clamped to +-270 deg; positive = left |
| brake pressure | **Derived** | If brake is on: `brake_min_bar + brake_bar_per_mps2 * deceleration`, clamped to 0..200 bar; otherwise 0 |

Tunable assumptions (`ReplayConfig`, defaults): wheelbase 3.6 m, steering ratio 12,
min speed 5 m/s, brake minimum 8 bar, 3 bar per m/s^2, position smoothing half-window 2.
These are modelling choices, not measurements of any real car.

Validation: replaying the demo lap's own x/y path recovers its scripted steering to
about 3.8 deg RMS on a 60 deg range (`ReplayRoundTrip` tests). It shows the derivation
is self-consistent, not that it matches a real car.

## Demo mode (no `--csv`)

Everything is **synthetic**: ten-ish hand-written keyframes in `DemoScenario.cpp`;
rpm is computed from speed and gear with made-up ratios; x/y is integrated from a
kinematic bicycle model.

## Not modelled yet

Tyre and gearbox temperatures, lateral/longitudinal g, yaw rate as a transmitted channel.
