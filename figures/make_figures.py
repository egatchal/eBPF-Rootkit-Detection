#!/usr/bin/env python3
"""Regenerate every paper figure from data/ (produced by derive_data.py).

One instrument, four versions of the helper list (base -> V1 -> V2 -> V3), scored
over the full attack corpus. Outputs vector PDF (LaTeX) + 300-dpi PNG into out/.
Run reproducibly:  ./render.sh
"""
import csv
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch, Rectangle

from matplotlib.colors import LinearSegmentedColormap

import style
style.apply()

SEQ = LinearSegmentedColormap.from_list("seq_blue", ["#FFFFFF", style.BLUE])

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
OUT = os.path.join(HERE, "out")
os.makedirs(OUT, exist_ok=True)

VERSIONS = ["base", "V1", "V2", "V3"]
VLABEL = {"base": "base\n(2 helpers)", "V1": "V1 core\n(9 helpers)",
          "V2": "V2 extended\n(+output/kread/net)", "V3": "V3 structural\n(+prog-type/kfunc)"}
MLABEL = {"base": "base\n2 helpers", "V1": "V1\n9 helpers",
          "V2": "V2\n+channels", "V3": "V3\n+structural"}  # compact, for the matrix
TIER_RANK = {"base": 0, "V1": 1, "V2": 2, "V3": 3, "never": 99}
CAP_ORDER = ["Read memory", "Network tamper", "Write user memory",
             "Forge a return", "Kill a process"]


def read_csv(name):
    with open(os.path.join(DATA, name), newline="") as f:
        rows = [ln for ln in f if not ln.lstrip().startswith("#")]
    return list(csv.DictReader(rows))


def save(fig, stem):
    for ext in ("pdf", "png"):
        fig.savefig(os.path.join(OUT, f"{stem}.{ext}"))
    plt.close(fig)
    print(f"  wrote out/{stem}.pdf, out/{stem}.png")


# --- Fig 1: RQ1 -- per capability, detected (by the widest version) vs. evades --
def fig_capability():
    rows = read_csv("per_attack.csv")
    det, eva = {}, {}
    for r in rows:
        c = r["capability"]
        caught = r["caught_at"] != "never"
        det[c] = det.get(c, 0) + (1 if caught else 0)
        eva[c] = eva.get(c, 0) + (0 if caught else 1)
    caps = [c for c in CAP_ORDER if c in det]
    caps.sort(key=lambda c: det[c] + eva[c])
    d = [det[c] for c in caps]
    e = [eva[c] for c in caps]
    y = range(len(caps))

    fig, ax = plt.subplots(figsize=(7.2, 3.7))
    ax.barh(y, d, color=style.BLUE, height=0.62, label="Detected (widest list)", zorder=3)
    ax.barh(y, e, left=d, color=style.VERM, height=0.62, label="Evades every list", zorder=3)
    for i, (di, ei) in enumerate(zip(d, e)):
        if di:
            ax.text(di / 2, i, str(di), ha="center", va="center", color="white",
                    fontsize=9, fontweight="bold", zorder=5)
        if ei:
            ax.text(di + ei / 2, i, str(ei), ha="center", va="center", color="white",
                    fontsize=9, fontweight="bold", zorder=5)
        ax.text(di + ei + 0.6, i, f"{ei}/{di + ei} evade", va="center",
                fontsize=8.5, color=style.MUTED)
    ax.set_yticks(list(y)); ax.set_yticklabels(caps)
    ax.set_xlabel("eBPF attack programs built")
    ax.set_xlim(0, max(di + ei for di, ei in zip(d, e)) + 12)
    ax.set_title("Which capabilities can evade a helper-based detector")
    style.despine(ax, left=False); ax.tick_params(axis="y", length=0)
    ax.legend(loc="lower right", ncol=1)
    save(fig, "fig1_capability_escape")


# --- Fig 2: RQ2 -- detection coverage per version ------------------------------
def fig_coverage():
    rows = read_csv("coverage_4tier.csv")
    labels = [r["version"] for r in rows]
    caught = [int(r["caught"]) for r in rows]
    total = int(rows[0]["total"])
    x = range(len(labels))
    fig, ax = plt.subplots(figsize=(7.2, 4.1))
    style.value_grid(ax, "y")
    ax.bar(x, caught, color=style.BLUE, width=0.62, zorder=3)
    for i, c in enumerate(caught):
        ax.text(i, c + total * 0.012, f"{c}\n{c/total*100:.0f}%", ha="center",
                va="bottom", fontsize=9.5, color=style.INK, linespacing=1.15)
    ax.set_xticks(list(x)); ax.set_xticklabels([VLABEL[v] for v in VERSIONS])
    ax.set_ylabel(f"Attacks detected (of {total})")
    ax.set_ylim(0, total * 0.9)
    ax.set_title("Detection coverage across the four detector versions")
    style.despine(ax)
    save(fig, "fig2_coverage")


# --- Fig 3: RQ3 -- coverage vs. false-positive cost (one % axis) ---------------
def fig_tradeoff():
    rows = read_csv("coverage_4tier.csv")
    labels = [VLABEL[v] for v in VERSIONS]
    mal = [int(r["caught"]) / int(r["total"]) * 100 for r in rows]
    fp = [int(r["benign_fp"]) / int(r["benign_total"]) * 100 for r in rows]
    bt = int(rows[0]["benign_total"])
    x = range(len(labels)); w = 0.38
    fig, ax = plt.subplots(figsize=(7.4, 4.1))
    style.value_grid(ax, "y")
    b1 = ax.bar([i - w / 2 for i in x], mal, width=w, color=style.BLUE,
                label="Attacks detected", zorder=3)
    b2 = ax.bar([i + w / 2 for i in x], fp, width=w, color=style.VERM,
                label=f"Benign tools flagged (of {bt}, false positive)", zorder=3)
    for bars in (b1, b2):
        for rect in bars:
            h = rect.get_height()
            ax.text(rect.get_x() + rect.get_width() / 2, h + 1.6, f"{h:.0f}%",
                    ha="center", va="bottom", fontsize=9, color=style.INK)
    ax.set_xticks(list(x)); ax.set_xticklabels(labels)
    ax.set_ylabel("Percent"); ax.set_ylim(0, 100)
    ax.set_title("Each widening buys coverage at a rising false-positive cost")
    ax.legend(loc="upper left")
    style.despine(ax)
    save(fig, "fig3_tradeoff")


# --- Fig 4 (main text): compact capability x version coverage heatmap ----------
def fig_coverage_heatmap():
    rows = read_csv("per_attack.csv")
    caps = [c for c in CAP_ORDER if any(r["capability"] == c for r in rows)]
    # cumulative caught fraction per capability x version
    frac = []   # rows = capability, cols = version
    anno = []
    totals = {c: sum(1 for r in rows if r["capability"] == c) for c in caps}
    for c in caps:
        n = totals[c]
        cell_f, cell_a = [], []
        for ci, v in enumerate(VERSIONS):
            caught = sum(1 for r in rows if r["capability"] == c
                         and TIER_RANK[r["caught_at"]] <= ci)
            cell_f.append(caught / n)
            cell_a.append(f"{caught}/{n}")
        frac.append(cell_f); anno.append(cell_a)

    fig, ax = plt.subplots(figsize=(6.8, 2.9))
    im = ax.imshow(frac, cmap=SEQ, vmin=0, vmax=1, aspect="auto")
    for i in range(len(caps)):
        for j in range(4):
            ax.text(j, i, anno[i][j], ha="center", va="center", fontsize=9.5,
                    color=("white" if frac[i][j] > 0.55 else style.INK))
    ax.set_xticks(range(4)); ax.set_xticklabels([MLABEL[v] for v in VERSIONS],
                                                 fontsize=9)
    ax.xaxis.set_ticks_position("top"); ax.xaxis.set_label_position("top")
    ax.set_yticks(range(len(caps)))
    ax.set_yticklabels([f"{c}  (n={totals[c]})" for c in caps])
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    # thin white gridlines between cells
    ax.set_xticks([x - 0.5 for x in range(1, 4)], minor=True)
    ax.set_yticks([y - 0.5 for y in range(1, len(caps))], minor=True)
    ax.grid(which="minor", color="white", linewidth=2)
    cb = fig.colorbar(im, ax=ax, fraction=0.045, pad=0.03)
    cb.set_label("Share of attacks detected", fontsize=9)
    cb.outline.set_visible(False)
    ax.set_title("Detection coverage by capability and detector version", pad=26)
    fig.subplots_adjust(top=0.80, left=0.26, right=0.98, bottom=0.04)
    save(fig, "fig4_coverage_heatmap")


# --- Fig 5 (appendix): the full per-attack coverage matrix ---------------------
def fig_attack_matrix():
    rows = read_csv("per_attack.csv")
    # order: by capability band, then by first-detecting version (caught first)
    rows.sort(key=lambda r: (CAP_ORDER.index(r["capability"]),
                             TIER_RANK[r["caught_at"]], r["fixture"]))
    n = len(rows)
    fig, ax = plt.subplots(figsize=(6.6, max(9.0, n * 0.165)))
    light = "#ECECE7"
    for ri, r in enumerate(rows):
        yy = n - 1 - ri  # top-to-bottom
        rank = TIER_RANK[r["caught_at"]]
        for ci in range(4):
            caught = rank <= ci
            ax.add_patch(Rectangle((ci + 0.06, yy + 0.12), 0.88, 0.76,
                                   facecolor=style.BLUE if caught else light,
                                   edgecolor="white", linewidth=0.8))
    ax.set_xlim(0, 4); ax.set_ylim(0, n)
    ax.set_xticks([i + 0.5 for i in range(4)])
    ax.set_xticklabels([MLABEL[v] for v in VERSIONS], fontsize=8.5)
    ax.xaxis.set_ticks_position("top"); ax.xaxis.set_label_position("top")
    ax.set_yticks([n - 1 - i + 0.5 for i in range(n)])
    ax.set_yticklabels([r["fixture"] for r in rows], fontsize=5.6)
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    # capability band separators + labels down the right edge
    i = 0
    while i < n:
        cap = rows[i]["capability"]
        j = i
        while j < n and rows[j]["capability"] == cap:
            j += 1
        top = n - i; bot = n - j
        if i > 0:
            ax.axhline(bot + (top - bot), color=style.MUTED, linewidth=0.8)  # noop guard
        ax.plot([4.02, 4.02], [bot + 0.1, top - 0.1], color=style.MUTED,
                linewidth=2.5, clip_on=False)
        ax.text(4.1, (top + bot) / 2, f"{cap}\n(n={j - i})", va="center",
                ha="left", fontsize=7.5, color=style.INK, clip_on=False)
        i = j
    ax.set_title("Appendix: every attack built, and the first version that detects it",
                 fontsize=11, pad=22)
    fig.legend(handles=[Patch(color=style.BLUE, label="Detected"),
                        Patch(facecolor=light, edgecolor="white", label="Missed")],
               loc="lower center", ncol=2, bbox_to_anchor=(0.42, -0.006))
    fig.subplots_adjust(left=0.30, right=0.80, top=0.95, bottom=0.03)
    save(fig, "fig5_attack_matrix")


# --- Fig 6: all detectors on the fair loadable set (static + runtime) ----------
def fig_cross_detector():
    rows = read_csv("cross_detector.csv")
    labels = [r["label"].replace("\\n", "\n") for r in rows]
    caught = [int(r["caught"]) for r in rows]
    subm = [int(r["substitution_missed"]) for r in rows]
    floor = [int(r["structural_floor"]) for r in rows]
    total = caught[0] + subm[0] + floor[0]
    x = range(len(labels))

    fig, ax = plt.subplots(figsize=(7.6, 4.3))
    style.value_grid(ax, "y")
    ax.bar(x, caught, width=0.62, color=style.BLUE, label="Detected", zorder=3)
    ax.bar(x, subm, bottom=caught, width=0.62, color="#C9C9C2",
           label="Missed — reachable by a wider list (substitution)", zorder=3)
    ax.bar(x, floor, bottom=[c + s for c, s in zip(caught, subm)], width=0.62,
           color=style.VERM, label="Missed — off the helper axis (no list reaches)",
           zorder=3)
    for i in range(len(labels)):
        ax.text(i, caught[i] / 2, str(caught[i]), ha="center", va="center",
                color="white", fontsize=9, fontweight="bold", zorder=5)
        ax.text(i, caught[i] + subm[i] + floor[i] / 2, str(floor[i]), ha="center",
                va="center", color="white", fontsize=8.5, fontweight="bold", zorder=5)
    # divider between static and runtime detectors
    stat = sum(1 for r in rows if r["stage"] == "static")
    ax.axvline(stat - 0.5, color=style.MUTED, linewidth=1, linestyle=(0, (4, 3)))
    ax.text(stat / 2 - 0.5, total * 1.01, "static (pre-load)", ha="center",
            fontsize=8.5, color=style.MUTED)
    ax.text((stat + len(labels)) / 2 - 0.5, total * 1.01, "runtime", ha="center",
            fontsize=8.5, color=style.MUTED)
    ax.set_xticks(list(x)); ax.set_xticklabels(labels, fontsize=8.5)
    ax.set_ylabel(f"Evasions (of {total} loadable)")
    ax.set_ylim(0, total * 1.08)
    ax.set_title("Every detector on the fair loadable set — the floor no one reaches")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.16), ncol=1, fontsize=8.5)
    style.despine(ax)
    fig.subplots_adjust(bottom=0.28)
    save(fig, "fig6_cross_detector")


if __name__ == "__main__":
    print("Rendering figures ->", OUT)
    fig_capability()
    fig_coverage()
    fig_tradeoff()
    fig_coverage_heatmap()
    fig_attack_matrix()
    fig_cross_detector()
    print("done.")
