# Detection rules

Rules see only what a real receiver sees (ID, DLC, data, arrival timestamp). They never read
`Message::sender`; tests enforce that. All thresholds are **starting values**, not calibrated
truth: tune them on clean laps and record the numbers you settle on.

The `Detector` runs every rule on every frame and keeps the alerts. After an alert for a
(rule, ID) pair it suppresses repeats for 100 ms (counted, never silent), so an injection
attack produces a readable alert list; the first alert, which detection latency is measured
from, is never suppressed.

## SignalRangeRule: one signal at a time

| Alert | Severity | Fires when | Default limit |
|---|---|---|---|
| `unknown_id` | warning | frame ID not in the signal map | - |
| `malformed_frame` | warning | known ID, wrong DLC or illegal raw value | codec ranges |
| `speed_slew` | critical | speed changes faster than physics allows between consecutive frames | +106 km/h/s (3 g), -212 km/h/s (6 g) |
| `rpm_slew` | critical | rpm rate of change | 100 000 rpm/s (a gear change is about 40 000) |
| `throttle_slew` | critical | throttle rate of change | 5 000 %/s |
| `brake_pressure_slew` | critical | brake pressure rate of change | 5 000 bar/s |
| `steering_slew` | critical | steering rate of change | 1 500 deg/s |

Time differences are floored at 1 ms, so two frames of the same ID at the same instant with
different values (an injected duplicate) count as an enormous rate of change instead of being skipped.

## CrossSignalRule: relationships between signals (all warning)

| Alert | Fires when | Defaults |
|---|---|---|
| `throttle_brake_overlap` | throttle and brake both hard on, sustained | > 20 % and > 20 bar for 300 ms |
| `brake_flag_pressure_mismatch` | brake flag and pressure disagree, sustained | flag on and < 2 bar, or off and > 20 bar, for 200 ms |
| `speed_rpm_gear_mismatch` | rpm differs from ratio[gear] x speed, sustained | > 20 % for 200 ms, speed >= 30 km/h, **needs a gear-ratio table** |
| `unexplained_deceleration` | slowing hard with brake off and throttle closed, sustained | > 2 g over 100 ms, for 200 ms, throttle < 5 % |

Signals older than 50 ms are treated as missing and take no part in any check; a silent ECU
is a timing problem, handled by a later rule, not something to freeze into a cross-check.

## Known blind spots (pinned by tests in `DetectionLimits`)

* A lie that is small (under the 20 % speed/rpm/gear tolerance) and changes slowly stays
  under every threshold. A 5 % bias is not detected; a 40 % bias is.
* Frames that contradict a still-transmitting genuine ECU are caught by the slew rule almost
  immediately. A compromised ECU that is the only source of a signal, lying plausibly, is not.
* The speed/rpm/gear check needs gear ratios. The demo lap's are built in; a replayed real lap
  needs them calibrated first, so `main` leaves that check off for `--csv`.

## Measured on clean data

0 alerts, with cooldown disabled, on: the demo lap (4 203 frames), its 10 Hz replay with
derived steering and brake pressure, and 400 ms of live threaded traffic.
