"""Shared, paper-grade matplotlib styling for every figure in this directory.

One import gives every figure identical fonts, sizes, spines, grid and colors, so
the figure set reads as one system. Palette is the Okabe-Ito colorblind-safe set
(validated: CVD deltaE PASS in light mode); text never carries series color.
"""
import matplotlib as mpl
import matplotlib.pyplot as plt

# --- palette (Okabe-Ito subset; validated colorblind-safe) ----------------------
BLUE   = "#0072B2"   # primary / "detected" / static-detector family
VERM   = "#D55E00"   # secondary / "evades" / false-positive
GREEN  = "#009E73"   # tertiary
GRAY   = "#8C8C8C"   # neutral / runtime family / "mixed"
INK    = "#1A1A1A"   # primary text
MUTED  = "#5A5A5A"   # secondary text / axis
FAINT  = "#D7D7D2"   # grid / spines
SURFACE = "#FFFFFF"

def apply():
    mpl.rcParams.update({
        "figure.dpi": 120,
        "savefig.dpi": 300,
        "figure.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "savefig.bbox": "tight",
        "savefig.pad_inches": 0.04,
        "font.family": "DejaVu Sans",
        "font.size": 10.5,
        "axes.titlesize": 12,
        "axes.titleweight": "bold",
        "axes.titlepad": 10,
        "axes.labelsize": 10.5,
        "axes.labelcolor": MUTED,
        "axes.edgecolor": FAINT,
        "axes.linewidth": 0.8,
        "axes.titlecolor": INK,
        "text.color": INK,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "xtick.labelsize": 9.5,
        "ytick.labelsize": 9.5,
        "legend.fontsize": 9.5,
        "legend.frameon": False,
        "axes.grid": False,
        "axes.spines.top": False,
        "axes.spines.right": False,
    })

def despine(ax, left=True):
    """Keep it recessive: drop top/right (and optionally left) spines."""
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    if not left:
        ax.spines["left"].set_visible(False)
        ax.tick_params(left=False)

def value_grid(ax, axis="y"):
    ax.grid(axis=axis, color=FAINT, linewidth=0.7, alpha=0.9, zorder=0)
    ax.set_axisbelow(True)
