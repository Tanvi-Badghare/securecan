#!/usr/bin/env python3
"""Chart the attack x defence matrix written by `securecan --evaluate`.

    securecan --evaluate
    python tools/plot_matrix.py results/attack_matrix.csv --out results/attack_matrix.png
    python tools/plot_matrix.py results/attack_matrix.csv --out results/attack_matrix_dark.png --dark

Needs: pip install matplotlib

Three panels, one bar group per attack, one bar per defence:
  1. forged frames the consumer believed       (lower is better)
  2. genuine frames lost or wrongly rejected   (lower is better)
  3. worst error in the consumer's speed (km/h) (lower is better)
This is the project's headline result in one picture: no single defence is lowest everywhere.
"""
import argparse
import csv
import sys
from pathlib import Path


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("csv", help="attack_matrix.csv")
    ap.add_argument("--out", help="output image (default: next to the CSV, .png)")
    ap.add_argument("--dark", action="store_true", help="dark theme, larger text (for a site or README)")
    args = ap.parse_args(argv)

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        sys.exit("matplotlib is not installed: pip install matplotlib")

    with open(args.csv, newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        sys.exit(f"{args.csv}: no data rows")

    scenarios = list(dict.fromkeys(r["scenario"] for r in rows if r["scenario"] != "baseline"))
    defences = list(dict.fromkeys(r["defence"] for r in rows))
    lookup = {(r["scenario"], r["defence"]): r for r in rows}

    panels = [
        ("forged frames the consumer believed", lambda r: float(r["attack_accepted"])),
        ("genuine frames lost or rejected", lambda r: float(r["legit_lost_to_load"]) + float(r["legit_rejected"])),
        ("worst speed error (km/h)", lambda r: float(r["max_speed_error_kph"])),
    ]

    colours = None
    if args.dark:
        BG = "#05080c"
        plt.style.use("dark_background")
        plt.rcParams.update({
            "font.size": 13,
            "axes.facecolor": BG, "figure.facecolor": BG, "savefig.facecolor": BG,
            "grid.color": "#2a3440",
        })
        palette = ["#d7ff3a", "#7fd6ff", "#ff4d6d", "#ffb020", "#b794f6", "#5eead4"]
        colours = [palette[i % len(palette)] for i in range(len(defences))]
        figsize = (16, 10)
    else:
        figsize = (15, 5.2)

    fig, axes = plt.subplots(1, 3, figsize=figsize, sharey=True)
    height = 0.8 / len(defences)
    for ax, (title, value) in zip(axes, panels):
        for k, d in enumerate(defences):
            ys = [i + k * height for i in range(len(scenarios))]
            ax.barh(ys, [value(lookup[(s, d)]) for s in scenarios], height=height * 0.92, label=d,
                    color=colours[k] if colours else None)
        ax.set_title(title, fontsize=13 if args.dark else 10)
        ax.set_yticks([i + 0.4 - height / 2 for i in range(len(scenarios))])
        ax.set_yticklabels(scenarios)
        ax.invert_yaxis()
        ax.grid(axis="x", alpha=0.25)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=len(defences), fontsize=12 if args.dark else 9, title="defence")
    fig.suptitle("SecureCAN: every attack against every defence (demo lap, deterministic)",
                 fontsize=16 if args.dark else None)
    fig.tight_layout(rect=(0, 0.09 if not args.dark else 0.07, 1, 0.95))

    out = Path(args.out) if args.out else Path(args.csv).with_suffix(".png")
    fig.savefig(out, dpi=130)
    print("wrote", out)


if __name__ == "__main__":
    main()