#!/usr/bin/env python3
"""Plot what the consumer believed against the truth during one scenario run.

    securecan --scenario examples/replay_scenario.json --defence none --trace --results-dir results
    python tools/plot_trace.py results/trace_replay_none.csv --alerts results/alerts_replay_none.jsonl

    # dark theme with a caption, for a portfolio / README:
    python tools/plot_trace.py results/trace_replay_none.csv --alerts results/alerts_replay_none.jsonl \
        --dark --note "Replay blocked: the consumer's view matches the truth"

Needs: pip install matplotlib   (pandas is not required)

Top panel: true speed and the speed the consumer believed. Bottom panel: the same for brake
pressure. The shaded band is the attack window; vertical lines are detector alerts
(orange = warning, red = critical). A believed line that follows the truth is a defended
consumer; one that wanders off is a deceived one.
"""
import argparse
import csv
import json
import math
import sys
from pathlib import Path


def read_trace(path):
    cols = {k: [] for k in ("t", "ts", "bs", "tp", "bp", "att")}
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            cols["t"].append(float(row["t_s"]))
            cols["ts"].append(float(row["true_speed_kph"]))
            cols["bs"].append(float(row["believed_speed_kph"]) if row["believed_speed_kph"] else math.nan)
            cols["tp"].append(float(row["true_pressure_bar"]))
            cols["bp"].append(float(row["believed_pressure_bar"]) if row["believed_pressure_bar"] else math.nan)
            cols["att"].append(int(row["in_attack"]))
    if not cols["t"]:
        sys.exit(f"{path}: no data rows")
    return cols


def read_alerts(path):
    alerts = []
    if path and Path(path).exists():
        with open(path) as f:
            for line in f:
                line = line.strip()
                if line:
                    alerts.append(json.loads(line))
    return alerts


def attack_spans(t, flags):
    spans, start = [], None
    for ti, fl in zip(t, flags):
        if fl and start is None:
            start = ti
        if not fl and start is not None:
            spans.append((start, ti))
            start = None
    if start is not None:
        spans.append((start, t[-1]))
    return spans


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("trace", help="trace_*.csv written by securecan --scenario --trace")
    ap.add_argument("--alerts", help="alerts_*.jsonl from the same run")
    ap.add_argument("--out", help="output image (default: next to the trace, .png)")
    ap.add_argument("--title", help="figure title")
    ap.add_argument("--dark", action="store_true", help="dark theme, larger text (for a site or README)")
    ap.add_argument("--note", help="short caption drawn on the top panel")
    args = ap.parse_args(argv)

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        sys.exit("matplotlib is not installed: pip install matplotlib")

    # Colours: light theme keeps the original look.
    if args.dark:
        BG, TRUTH, BELIEVED = "#05080c", "#f2f4f7", "#d7ff3a"
        WARN, CRIT, ATTACK = "#ffb020", "#ff4d6d", "#ff4d6d"
        plt.style.use("dark_background")
        plt.rcParams.update({
            "font.size": 13,
            "axes.facecolor": BG, "figure.facecolor": BG, "savefig.facecolor": BG,
            "grid.color": "#2a3440",
        })
        figsize, lw_truth, lw_believed, span_alpha = (13, 8.1), 2.4, 2.4, 0.14
    else:
        BG, TRUTH, BELIEVED = "white", "black", "tab:blue"
        WARN, CRIT, ATTACK = "tab:orange", "tab:red", "tab:red"
        figsize, lw_truth, lw_believed, span_alpha = (10, 6.5), 1.6, 1.2, 0.10

    d = read_trace(args.trace)
    alerts = read_alerts(args.alerts)
    spans = attack_spans(d["t"], d["att"])

    fig, (ax1, ax2) = plt.subplots(2, 1, figsize=figsize, sharex=True)
    for ax in (ax1, ax2):
        for a, b in spans:
            ax.axvspan(a, b, color=ATTACK, alpha=span_alpha, label="attack window" if ax is ax1 and (a, b) == spans[0] else None)
        for al in alerts:
            colour = CRIT if al["severity"] == "critical" else WARN
            ax.axvline(al["t_us"] / 1e6, color=colour, alpha=0.35 if args.dark else 0.5, linewidth=0.7 if args.dark else 0.8)

    ax1.plot(d["t"], d["ts"], color=TRUTH, linewidth=lw_truth, label="true speed")
    ax1.plot(d["t"], d["bs"], color=BELIEVED, linewidth=lw_believed, linestyle="--", label="speed the consumer believed")
    ax1.set_ylabel("speed (km/h)")
    ax2.plot(d["t"], d["tp"], color=TRUTH, linewidth=lw_truth, label="true brake pressure")
    ax2.plot(d["t"], d["bp"], color=BELIEVED, linewidth=lw_believed, linestyle="--", label="pressure the consumer believed")
    ax2.set_ylabel("brake pressure (bar)")
    ax2.set_xlabel("time (s)")

    if alerts:
        ax1.plot([], [], color=WARN, label=f"detector alerts ({len(alerts)})")
    for ax in (ax1, ax2):
        ax.grid(alpha=0.25)
        ax.legend(loc="upper right", fontsize=10 if args.dark else 8)
    if args.note:
        ax1.text(0.02, 0.06, args.note, transform=ax1.transAxes, fontsize=15 if args.dark else 11,
                 fontweight="bold", color=BELIEVED if args.dark else "black", va="bottom",
                 bbox=dict(facecolor=BG, edgecolor="none", pad=5, alpha=0.85))
    fig.suptitle(args.title or Path(args.trace).stem.replace("trace_", "", 1).replace("_", " "))
    fig.tight_layout()

    out = Path(args.out) if args.out else Path(args.trace).with_suffix(".png")
    fig.savefig(out, dpi=130)
    print("wrote", out)


if __name__ == "__main__":
    main()