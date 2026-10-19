#!/usr/bin/env python3
"""Export one lap of public F1 telemetry (via FastF1) to the SecureCAN replay CSV.

    pip install fastf1 pandas
    python tools/fetch_telemetry.py 2024 Monza Q data/monza_2024_q.csv
    python tools/fetch_telemetry.py 2024 Monza Q data/lap.csv --driver VER --lap 12

Needs internet on first use (FastF1 caches downloads in --cache-dir).
Writes <out> and <out>.meta.json (what was exported, with which library version).

Output columns (see data/README.md):
    t_s,speed_kph,rpm,throttle_pct,brake,gear,x_m,y_m

NOTE: this script has not been run against the live FastF1 service by its author's
test suite; FastF1's API changes between releases. If a column name or method is
missing, the script says which one.
"""
import argparse
import datetime
import json
import sys
from pathlib import Path

REQUIRED = ["Time", "Speed", "RPM", "nGear", "Throttle", "Brake", "X", "Y"]


def parse_args(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("year", type=int)
    ap.add_argument("event", help="event name or round number, e.g. Monza or 16")
    ap.add_argument("session", help="FP1, FP2, FP3, Q, SQ, S or R")
    ap.add_argument("out", help="output CSV path")
    ap.add_argument("--driver", help="three-letter code or number; default: fastest lap overall")
    ap.add_argument("--lap", type=int, help="lap number (needs --driver); default: that driver's fastest")
    ap.add_argument("--cache-dir", default="cache")
    ap.add_argument(
        "--xy-scale",
        type=float,
        default=0.1,
        help="metres per FastF1 position unit (default 0.1: units are 1/10 m; verify for your version)",
    )
    return ap.parse_args(argv)


def pick_lap(session, driver, lap_number):
    laps = session.laps
    if driver:
        pick = getattr(laps, "pick_drivers", None) or getattr(laps, "pick_driver")
        laps = pick(driver)
    if lap_number is not None:
        if not driver:
            sys.exit("--lap requires --driver")
        rows = laps[laps["LapNumber"] == lap_number]
        if len(rows) == 0:
            sys.exit(f"no lap {lap_number} for {driver}")
        return rows.iloc[0]
    lap = laps.pick_fastest()
    if lap is None:
        sys.exit("no valid timed lap found in this selection")
    return lap


def main(argv=None):
    args = parse_args(argv)
    try:
        import fastf1
    except ImportError:
        sys.exit("fastf1 is not installed: pip install fastf1 pandas")

    Path(args.cache_dir).mkdir(parents=True, exist_ok=True)
    fastf1.Cache.enable_cache(args.cache_dir)

    session = fastf1.get_session(args.year, args.event, args.session)
    session.load(laps=True, telemetry=True, weather=False, messages=False)

    lap = pick_lap(session, args.driver, args.lap)
    tel = lap.get_telemetry()  # car data merged with position data

    missing = [c for c in REQUIRED if c not in tel.columns]
    if missing:
        sys.exit(f"FastF1 telemetry lacks expected columns {missing}; got {list(tel.columns)}")

    out = tel[REQUIRED].dropna().copy()
    if len(out) < 10:
        sys.exit(f"only {len(out)} usable samples; refusing to write a useless file")

    out["t_s"] = (out["Time"] - out["Time"].iloc[0]).dt.total_seconds()
    out["brake"] = out["Brake"].astype(int)
    out["x_m"] = out["X"] * args.xy_scale
    out["y_m"] = out["Y"] * args.xy_scale
    out = out.rename(
        columns={"Speed": "speed_kph", "RPM": "rpm", "Throttle": "throttle_pct", "nGear": "gear"}
    )
    cols = ["t_s", "speed_kph", "rpm", "throttle_pct", "brake", "gear", "x_m", "y_m"]
    out = out[cols].drop_duplicates(subset="t_s").sort_values("t_s")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out.to_csv(out_path, index=False, float_format="%.3f")

    duration = float(out["t_s"].iloc[-1])
    meta = {
        "source": "FastF1 (public F1 timing/telemetry feed)",
        "fastf1_version": getattr(fastf1, "__version__", "unknown"),
        "year": args.year,
        "event": args.event,
        "session": args.session,
        "driver": str(lap.get("Driver", args.driver)),
        "lap_number": int(lap["LapNumber"]) if "LapNumber" in lap else None,
        "lap_time": str(lap.get("LapTime", "")),
        "rows": int(len(out)),
        "duration_s": round(duration, 3),
        "mean_rate_hz": round((len(out) - 1) / duration, 2) if duration > 0 else None,
        "xy_scale_m_per_unit": args.xy_scale,
        "exported_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "note": "steering_deg and brake_pressure_bar are NOT in this file: SecureCAN derives them on load.",
    }
    Path(str(out_path) + ".meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"wrote {len(out)} rows, {duration:.1f} s, ~{meta['mean_rate_hz']} Hz -> {out_path}")


if __name__ == "__main__":
    main()
