#!/usr/bin/env python3
"""Regenerate every paper figure from the CSVs in data/.

Each figure is driven entirely by a CSV whose header names its source, so updating
a measurement is a one-line data edit + re-run -- no code change. Outputs both a
vector PDF (for LaTeX) and a 300-dpi PNG (for preview) into out/.

Run reproducibly in Docker:  ./render.sh      (see README.md)
"""
import csv
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

import style
style.apply()

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
OUT = os.path.join(HERE, "out")
os.makedirs(OUT, exist_ok=True)


def read_csv(name):
    """Read a CSV, skipping '#' comment lines; return list of dict rows."""
    path = os.path.join(DATA, name)
    with open(path, newline="") as f:
        rows = [ln for ln in f if not ln.lstrip().startswith("#")]
    return list(csv.DictReader(rows))


def save(fig, stem):
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(OUT, f"{stem}.{ext}"))
    plt.close(fig)
    print(f"  wrote out/{stem}.pdf, out/{stem}.png")


# --- Fig 1: RQ1 -- capability detected vs. evades (horizontal stacked) -----------
def fig_rq1():
    rows = read_csv("rq1_capability.csv")
    rows.sort(key=lambda r: int(r["detected"]) + int(r["evades"]))
    labels = [r["capability"] for r in rows]
    det = [int(r["detected"]) for r in rows]
    eva = [int(r["evades"]) for r in rows]
    y = range(len(labels))

    fig, ax = plt.subplots(figsize=(7.0, 3.6))
    ax.barh(y, det, color=style.BLUE, height=0.62, label="Detected",
            zorder=3)
    ax.barh(y, eva, left=det, color=style.VERM, height=0.62,
            label="Evades", zorder=3)
    # 2px surface gap between the two segments
    ax.barh(y, [0.0] * len(y), left=det, color=style.SURFACE,
            height=0.62, linewidth=0, zorder=4)

    for i, (d, e) in enumerate(zip(det, eva)):
        ax.text(d / 2, i, str(d), ha="center", va="center",
                color="white", fontsize=9, fontweight="bold", zorder=5)
        if e:
            ax.text(d + e / 2, i, str(e), ha="center", va="center",
                    color="white", fontsize=9, fontweight="bold", zorder=5)
        ax.text(d + e + 0.4, i, f"{e}/{d + e} evade", va="center",
                fontsize=8.5, color=style.MUTED)

    ax.set_yticks(list(y))
    ax.set_yticklabels(labels)
    ax.set_xlabel("eBPF programs tested")
    ax.set_xlim(0, max(d + e for d, e in zip(det, eva)) + 9)
    ax.set_title("Which capabilities can evade a helper-based detector")
    style.despine(ax, left=False)
    ax.tick_params(axis="y", length=0)
    ax.legend(loc="lower right", ncol=2, bbox_to_anchor=(1.0, -0.02))
    save(fig, "fig1_rq1_capability")


# --- Fig 2: RQ2 -- detection coverage per detector -------------------------------
def fig_rq2_coverage():
    rows = read_csv("rq2_coverage.csv")
    labels = [r["detector"] for r in rows]
    caught = [int(r["caught"]) for r in rows]
    total = int(rows[0]["total"])
    colors = [style.BLUE if r["family"] == "static" else style.GRAY
              for r in rows]
    x = range(len(labels))

    fig, ax = plt.subplots(figsize=(7.2, 4.0))
    style.value_grid(ax, "y")
    ax.bar(x, caught, color=colors, width=0.64, zorder=3)
    for i, c in enumerate(caught):
        ax.text(i, c + total * 0.012, f"{c}\n{c/total*100:.0f}%",
                ha="center", va="bottom", fontsize=9, color=style.INK,
                linespacing=1.15)

    ax.set_xticks(list(x))
    ax.set_xticklabels([l.replace(" (", "\n(") for l in labels])
    ax.set_ylabel(f"Evasive samples detected (of {total})")
    ax.set_ylim(0, total * 0.9)
    ax.set_title("Detection coverage of the evasion corpus")
    # family legend via proxy handles (color encodes family, not a series)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color=style.BLUE, label="Static helper list (widened)"),
                       Patch(color=style.GRAY, label="Runtime detector")],
              loc="upper left")
    style.despine(ax)
    save(fig, "fig2_rq2_coverage")


# --- Fig 3: RQ3 -- coverage vs. false-positive cost (grouped, one % axis) --------
def fig_rq3_tradeoff():
    rows = read_csv("rq3_tradeoff.csv")
    labels = [r["stage"] for r in rows]
    sub = [float(r["substitution_caught_pct"]) for r in rows]
    fp = [float(r["benign_fp_pct"]) for r in rows]
    x = range(len(labels))
    w = 0.38

    fig, ax = plt.subplots(figsize=(7.0, 4.0))
    style.value_grid(ax, "y")
    b1 = ax.bar([i - w / 2 for i in x], sub, width=w, color=style.BLUE,
                label="Substitution evasions detected", zorder=3)
    b2 = ax.bar([i + w / 2 for i in x], fp, width=w, color=style.VERM,
                label="Benign tools flagged (false positive)", zorder=3)
    for bars in (b1, b2):
        for rect in bars:
            h = rect.get_height()
            ax.text(rect.get_x() + rect.get_width() / 2, h + 1.5,
                    f"{h:.0f}%", ha="center", va="bottom", fontsize=9,
                    color=style.INK)

    ax.set_xticks(list(x))
    ax.set_xticklabels([l.replace(" (", "\n(") for l in labels])
    ax.set_ylabel("Percent")
    ax.set_ylim(0, 100)
    ax.set_title("Widening the list buys coverage at a rising false-positive cost")
    ax.legend(loc="upper left")
    style.despine(ax)
    save(fig, "fig3_rq3_tradeoff")


# --- Fig 4: structural floor -- what no watchlist width can reach ----------------
def fig_survivors():
    rows = read_csv("rq2_survivors.csv")
    labels = [r["stage"] for r in rows]
    subm = [int(r["substitution_missed"]) for r in rows]
    floor = [int(r["structural_floor"]) for r in rows]
    x = range(len(labels))

    fig, ax = plt.subplots(figsize=(7.0, 4.0))
    style.value_grid(ax, "y")
    ax.bar(x, subm, width=0.6, color=style.BLUE,
           label="Substitution (shrinks as list widens)", zorder=3)
    ax.bar(x, floor, bottom=subm, width=0.6, color=style.VERM,
           label="Structural floor (semantic-gap + fragmentation)", zorder=3)
    for i, (s, f) in enumerate(zip(subm, floor)):
        ax.text(i, s / 2, str(s), ha="center", va="center", color="white",
                fontsize=9, fontweight="bold", zorder=5)
        ax.text(i, s + f / 2, str(f), ha="center", va="center", color="white",
                fontsize=9, fontweight="bold", zorder=5)
        ax.text(i, s + f + 1.2, f"{s + f} missed", ha="center", va="bottom",
                fontsize=9, color=style.INK)

    ax.set_xticks(list(x))
    ax.set_xticklabels([l.replace(" (", "\n(") for l in labels])
    ax.set_ylabel("Evasive samples still missed (of 79)")
    ax.set_ylim(0, 75)
    ax.set_title("No watchlist width reaches the structural floor")
    ax.legend(loc="upper right")
    style.despine(ax)
    save(fig, "fig4_structural_floor")


if __name__ == "__main__":
    print("Rendering figures ->", OUT)
    fig_rq1()
    fig_rq2_coverage()
    fig_rq3_tradeoff()
    fig_survivors()
    print("done.")
