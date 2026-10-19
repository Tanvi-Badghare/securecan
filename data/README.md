# data/

Telemetry CSVs that SecureCAN can replay (`securecan --csv <file>`).

## CSV contract

| Column | Unit | Notes |
|---|---|---|
| `t_s` | s | Strictly increasing. Shifted so the first usable row is 0. |
| `speed_kph` | km/h | Clamped to 0..400 on load (clamps are counted and printed). |
| `rpm` | rpm | Clamped to 0..15000. |
| `throttle_pct` | % | Clamped to 0..100. |
| `brake` | 0/1 or true/false | **On/off only**: public F1 data has no brake pressure. |
| `gear` | 0..8 | 0 = neutral. |
| `x_m`, `y_m` | m | Track position. Steering is derived from this path. |

Header names are case-insensitive, column order is free, extra columns are ignored.
Rows with empty/non-finite values or non-advancing time are dropped and reported.

## Files

| File | What it is |
|---|---|
| `sample_lap.csv` | **Synthetic.** The built-in demo lap sampled at 10 Hz (`securecan --export-demo-csv data/sample_lap.csv`). Not real F1 data. Its x/y path is linearly interpolated between scenario keyframes, so path length is only approximately consistent with the speed trace. |
| `*.csv` from `tools/fetch_telemetry.py` | Real public F1 telemetry for one lap, plus a `.meta.json` recording event, driver, lap and library version. |

## Getting real data

```
pip install fastf1 pandas
python tools/fetch_telemetry.py 2024 Monza Q data/monza_2024_q.csv
./securecan --csv data/monza_2024_q.csv
```

FastF1 position units are believed to be 1/10 metre (`--xy-scale 0.1`). Check this
against a known track length before trusting derived steering.
The public feed is sampled far more coarsely than the 100 Hz the ECUs transmit at;
`TableSource` interpolates linearly between samples.

## Terms of use

Formula 1 timing data is not yours to redistribute freely. Read FastF1's documentation
and the data's terms before committing real laps to a public repository. Safe default:
commit only synthetic or very small excerpts, and keep full downloads out of git
(add them to `.gitignore`).
