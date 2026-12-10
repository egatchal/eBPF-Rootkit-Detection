#!/usr/bin/env python3
"""Regenerate every paper figure from data/.

Single basis: the EXECUTION-VERIFIED ATTACK-LEVEL set of 62 attacks (and 85 benign tools) --
every attack verified to perform its malicious goal in-guest, with multi-program fragmentation
chains scored as ONE attack that evades only if every leg evades (results/deed-positive-corpus.md).
EXTERNAL detectors only -- the one external tool, ebpfkit-monitor, run at four
widening watchlists (base->V1->V2->V3), plus the two runtime detectors (load-time,
bpftool). No in-repo static-helper-scan. Source: results/ebpfkit-tiers.md and
results/deed-positive-corpus.md. Each CSV header names its exact source.

Outputs vector PDF (LaTeX) + 300-dpi PNG into out/. Run: ./render.sh
"""
import csv
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

import style
style.apply()

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
OUT = os.path.join(HERE, "out")
os.makedirs(OUT, exist_ok=True)


def read_csv(name):
    with open(os.path.join(DATA, name), newline="") as f:
        rows = [ln for ln in f if not ln.lstrip().startswith("#")]
    return list(csv.DictReader(rows))


def save(fig, stem):
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(OUT, f"{stem}.{ext}"))
    plt.close(fig)
    print(f"  wrote out/{stem}.pdf, out/{stem}.png")


def wrap(label):
    return label.replace(" (", "\n(", 1)


# --- Fig 1: RQ1 -- per capability, detected vs. evades --------------------------
def fig_capability():
    rows = read_csv("capability.csv")
    rows.sort(key=lambda r: int(r["detected"]) + int(r["evades"]))
    labels = [r["capability"] for r in rows]
    det = [int(r["detected"]) for r in rows]
    eva = [int(r["evades"]) for r in rows]
    y = range(len(labels))

    fig, ax = plt.subplots(figsize=(7.2, 3.7))
    ax.barh(y, det, color=style.BLUE, height=0.62, label="Detected (widest list, ebpfkit V3)", zorder=3)
    ax.barh(y, eva, left=det, color=style.VERM, height=0.62, label="Evades every list", zorder=3)
    for i, (d, e) in enumerate(zip(det, eva)):
        if d:
            ax.text(d / 2, i, str(d), ha="center", va="center", color="white",
                    fontsize=9, fontweight="bold", zorder=5)
        if e:
            ax.text(d + e / 2, i, str(e), ha="center", va="center", color="white",
                    fontsize=9, fontweight="bold", zorder=5)
        ax.text(d + e + 0.5, i, f"{e}/{d + e} evade", va="center", fontsize=8.5,
                color=style.MUTED)
    ax.set_yticks(list(y)); ax.set_yticklabels(labels)
    ax.set_xlabel("eBPF attacks (of 62)")
    ax.set_xlim(0, max(d + e for d, e in zip(det, eva)) + 11)
    ax.set_title("Which capabilities can evade a helper-based detector")
    style.despine(ax, left=False); ax.tick_params(axis="y", length=0)
    ax.legend(loc="lower right")
    save(fig, "fig1_capability")


# --- Fig 2: RQ2 -- coverage per helper-ID detector (ebpfkit x4 widths + load/post-load) --
def fig_coverage():
    rows = read_csv("coverage.csv")
    labels = [wrap(r["detector"]) for r in rows]
    caught = [int(r["caught"]) for r in rows]
    total = int(rows[0]["total"])
    colors = [style.BLUE if r["family"] == "static" else style.GRAY for r in rows]
    x = range(len(labels))

    fig, ax = plt.subplots(figsize=(8.4, 4.3))
    style.value_grid(ax, "y")
    ax.bar(x, caught, color=colors, width=0.66, zorder=3)
    for i, c in enumerate(caught):
        ax.text(i, c + total * 0.012, f"{c}\n{c/total*100:.0f}%", ha="center",
                va="bottom", fontsize=8.5, color=style.INK, linespacing=1.15)
    # pre-load | in-kernel vantage divider (both sides read the same helper-ID signal)
    nstat = sum(1 for r in rows if r["family"] == "static")
    ax.axvline(nstat - 0.5, color=style.MUTED, linewidth=1, linestyle=(0, (4, 3)))
    ax.set_xticks(list(x)); ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylabel(f"Evasions detected (of {total})")
    ax.set_ylim(0, total * 0.82)
    ax.set_title("Detection coverage across helper-ID detectors", pad=16)
    ax.legend(handles=[Patch(color=style.BLUE, label="helper scan, pre-load (ebpfkit, widening)"),
                       Patch(color=style.GRAY, label="helper scan, in-kernel (load-time / post-load)")],
              loc="upper left")
    style.despine(ax)
    save(fig, "fig2_coverage")


# --- Fig 3: RQ3 -- coverage vs. false-positive cost (one % axis) ----------------
def fig_tradeoff():
    rows = read_csv("tradeoff.csv")
    labels = [wrap(r["stage"]) for r in rows]
    cov = [float(r["coverage_pct"]) for r in rows]
    fp = [float(r["benign_fp_pct"]) for r in rows]
    x = range(len(labels)); w = 0.38

    fig, ax = plt.subplots(figsize=(7.2, 4.1))
    style.value_grid(ax, "y")
    b1 = ax.bar([i - w / 2 for i in x], cov, width=w, color=style.BLUE,
                label="Attacks detected (of 62)", zorder=3)
    b2 = ax.bar([i + w / 2 for i in x], fp, width=w, color=style.VERM,
                label="Benign tools flagged (of 85, false positive)", zorder=3)
    for bars in (b1, b2):
        for rect in bars:
            h = rect.get_height()
            ax.text(rect.get_x() + rect.get_width() / 2, h + 1.6, f"{h:.0f}%",
                    ha="center", va="bottom", fontsize=9, color=style.INK)
    ax.set_xticks(list(x)); ax.set_xticklabels(labels)
    ax.set_ylabel("Percent"); ax.set_ylim(0, 100)
    ax.set_title("Widening the one helper list: more coverage, a steep FP cost")
    ax.legend(loc="upper left")
    style.despine(ax)
    save(fig, "fig3_tradeoff")


# --- Fig 4: the attacks no watchlist width can catch ----------------------------
def fig_floor():
    rows = read_csv("floor.csv")
    labels = [wrap(r["stage"]) for r in rows]
    subm = [int(r["substitution_missed"]) for r in rows]
    never = [int(r["never_caught"]) for r in rows]
    x = range(len(labels))

    fig, ax = plt.subplots(figsize=(7.2, 4.1))
    style.value_grid(ax, "y")
    ax.bar(x, subm, width=0.6, color=style.BLUE,
           label="Substitution (shrinks as list widens)", zorder=3)
    ax.bar(x, never, bottom=subm, width=0.6, color=style.VERM,
           label="Caught by no watchlist width", zorder=3)
    for i, (s, f) in enumerate(zip(subm, never)):
        ax.text(i, s / 2, str(s), ha="center", va="center", color="white",
                fontsize=9, fontweight="bold", zorder=5)
        ax.text(i, s + f / 2, str(f), ha="center", va="center", color="white",
                fontsize=9, fontweight="bold", zorder=5)
        ax.text(i, s + f + 1.0, f"{s + f} missed", ha="center", va="bottom",
                fontsize=9, color=style.INK)
    ax.set_xticks(list(x)); ax.set_xticklabels(labels)
    ax.set_ylabel("Attacks still missed (of 62)")
    ax.set_ylim(0, 58)
    ax.set_title("The attacks no watchlist width can catch", pad=34)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2,
              borderaxespad=0.3, columnspacing=1.6, handletextpad=0.5)
    style.despine(ax)
    save(fig, "fig4_floor")


# --- Fig 5: attack-TYPE (taxonomy root) -- detected vs. evades -------------------
def fig_technique():
    rows = read_csv("technique.csv")
    rows.sort(key=lambda r: int(r["detected"]) + int(r["evades"]))
    labels = [r["root"] for r in rows]
    det = [int(r["detected"]) for r in rows]
    eva = [int(r["evades"]) for r in rows]
    y = range(len(labels))

    fig, ax = plt.subplots(figsize=(7.4, 3.5))
    ax.barh(y, det, color=style.BLUE, height=0.62, label="Detected (ebpfkit V3)", zorder=3)
    ax.barh(y, eva, left=det, color=style.VERM, height=0.62, label="Evades every width", zorder=3)
    for i, (d, e) in enumerate(zip(det, eva)):
        if d:
            ax.text(d / 2, i, str(d), ha="center", va="center", color="white",
                    fontsize=9, fontweight="bold", zorder=5)
        if e:
            ax.text(d + e / 2, i, str(e), ha="center", va="center", color="white",
                    fontsize=9, fontweight="bold", zorder=5)
        ax.text(d + e + 0.5, i, f"{e}/{d + e} evade", va="center", fontsize=8.5,
                color=style.MUTED)
    ax.set_yticks(list(y)); ax.set_yticklabels(labels)
    ax.set_xlabel("eBPF attacks (of 62)")
    ax.set_xlim(0, max(d + e for d, e in zip(det, eva)) + 11)
    ax.set_title("Which evasion techniques a helper list can reach")
    style.despine(ax, left=False); ax.tick_params(axis="y", length=0)
    ax.legend(loc="lower right")
    save(fig, "fig5_technique")


# --- Fig 6: per-detector, caught vs uncaught by evasion class (small multiples) --
def fig_class_by_detector():
    rows = read_csv("class_by_detector.csv")
    # fixed detector order (widening, then the two in-kernel vantages)
    det_order = ["ebpfkit-monitor base", "ebpfkit-monitor V1", "ebpfkit-monitor V2",
                 "ebpfkit-monitor V3", "load-time", "bpftool-based"]
    # fixed class order, largest class at top of each panel
    cls_order = ["Substitution", "Fragmentation", "Semantic-gap", "Mixed"]
    by_det = {d: {} for d in det_order}
    for r in rows:
        by_det[r["detector"]][r["evasion_class"]] = (int(r["caught"]), int(r["total"]))

    xmax = max(t for d in by_det.values() for _, t in d.values())  # 45
    y = range(len(cls_order))

    fig, axes = plt.subplots(2, 3, figsize=(9.6, 3.9), sharex=True, sharey=True)
    for ax, det in zip(axes.flat, det_order):
        caught = [by_det[det][c][0] for c in cls_order]
        total = [by_det[det][c][1] for c in cls_order]
        miss = [t - c for c, t in zip(caught, total)]
        # plot top-to-bottom in cls_order
        yy = [len(cls_order) - 1 - i for i in y]
        ax.barh(yy, caught, color=style.BLUE, height=0.64, zorder=3)
        ax.barh(yy, miss, left=caught, color=style.VERM, height=0.64, zorder=3)
        for j, (c, t) in enumerate(zip(caught, total)):
            yv = len(cls_order) - 1 - j
            ax.text(t + xmax * 0.03, yv, f"{c}/{t}", va="center", fontsize=8.3,
                    color=style.INK if c else style.MUTED)
        ax.set_title(det, fontsize=10.5, pad=6)
        ax.set_yticks(list(range(len(cls_order))))
        ax.set_yticklabels(list(reversed(cls_order)), fontsize=9)
        ax.set_xlim(0, xmax * 1.22)
        ax.tick_params(axis="y", length=0)
        style.despine(ax, left=False)
    for ax in axes[1, :]:
        ax.set_xlabel("eBPF attacks")
    fig.legend(handles=[Patch(color=style.BLUE, label="Caught"),
                        Patch(color=style.VERM, label="Evades")],
               loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.02))
    fig.suptitle("Caught vs. evaded by evasion class, per detector",
                 fontsize=12, fontweight="bold", x=0.5, y=1.08)
    fig.tight_layout(rect=(0, 0, 1, 0.98))
    save(fig, "fig6_class_by_detector")


# --- Fig 7: per-detector, caught vs uncaught by capability (small multiples) -----
def fig_capability_by_detector():
    rows = read_csv("capability_by_detector.csv")
    det_order = ["ebpfkit-monitor base", "ebpfkit-monitor V1", "ebpfkit-monitor V2",
                 "ebpfkit-monitor V3", "load-time", "bpftool-based"]
    cap_order = ["Read memory", "Forge a return", "Network tamper",
                 "Write user memory", "Kill a process"]
    by_det = {d: {} for d in det_order}
    for r in rows:
        by_det[r["detector"]][r["capability"]] = (int(r["caught"]), int(r["total"]))

    xmax = max(t for d in by_det.values() for _, t in d.values())  # 33
    n = len(cap_order)

    fig, axes = plt.subplots(2, 3, figsize=(9.6, 3.9), sharex=True, sharey=True)
    for ax, det in zip(axes.flat, det_order):
        caught = [by_det[det][c][0] for c in cap_order]
        total = [by_det[det][c][1] for c in cap_order]
        miss = [t - c for c, t in zip(caught, total)]
        yy = [n - 1 - i for i in range(n)]
        ax.barh(yy, caught, color=style.BLUE, height=0.64, zorder=3)
        ax.barh(yy, miss, left=caught, color=style.VERM, height=0.64, zorder=3)
        for j, (c, t) in enumerate(zip(caught, total)):
            ax.text(t + xmax * 0.03, n - 1 - j, f"{c}/{t}", va="center", fontsize=8.3,
                    color=style.INK if c else style.MUTED)
        ax.set_title(det, fontsize=10.5, pad=6)
        ax.set_yticks(list(range(n)))
        ax.set_yticklabels(list(reversed(cap_order)), fontsize=9)
        ax.set_xlim(0, xmax * 1.22)
        ax.tick_params(axis="y", length=0)
        style.despine(ax, left=False)
    for ax in axes[1, :]:
        ax.set_xlabel("eBPF attacks")
    fig.legend(handles=[Patch(color=style.BLUE, label="Caught"),
                        Patch(color=style.VERM, label="Evades")],
               loc="upper center", ncol=2, bbox_to_anchor=(0.5, 1.02))
    fig.suptitle("Caught vs. evaded by capability, per detector",
                 fontsize=12, fontweight="bold", x=0.5, y=1.08)
    fig.tight_layout(rect=(0, 0, 1, 0.98))
    save(fig, "fig7_capability_by_detector")


# Registry: short name -> builder. Order here is the "render all" order.
FIGURES = {
    "fig1": fig_capability,
    "fig2": fig_coverage,
    "fig3": fig_tradeoff,
    "fig4": fig_floor,
    "fig5": fig_technique,
    "fig6": fig_class_by_detector,
    "fig7": fig_capability_by_detector,
}

if __name__ == "__main__":
    import sys
    wanted = sys.argv[1:]  # e.g. "fig1 fig3"; empty = render all
    unknown = [w for w in wanted if w not in FIGURES]
    if unknown:
        print("unknown figure(s):", " ".join(unknown))
        print("choose from:", " ".join(FIGURES))
        sys.exit(64)
    todo = wanted or list(FIGURES)
    print("Rendering figures ->", OUT)
    for name in todo:
        FIGURES[name]()
    print("done.")
