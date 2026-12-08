# figures/ — reproducible paper figures

Publication-grade figures for the write-up, rendered from data files by one script so the
whole set is **uniform** (one style module) and **reproducible** (one command, in Docker, no host
Python needed).

## Regenerate

```sh
figures/render.sh
```

Builds a pinned `python:3.12-slim` + `matplotlib==3.9.2` image and writes both a vector **PDF**
(for LaTeX `\includegraphics`) and a 300-dpi **PNG** (for preview) per figure into `out/`.

## The figures

| File | RQ | Shows | Data file |
|------|----|-------|-----------|
| `fig1_rq1_capability` | RQ1 | Per capability, programs detected vs. that evade — read is the leaky one; write/forge/kill are nearly forced onto a monitored helper | `data/rq1_capability.csv` |
| `fig2_rq2_coverage` | RQ2 | Evasion-corpus detection rate per detector (the one helper list at three widths, plus two runtime detectors) | `data/rq2_coverage.csv` |
| `fig3_rq3_tradeoff` | RQ3 | The headline trade-off: substitution coverage vs. benign false-positive rate as the list widens | `data/rq3_tradeoff.csv` |
| `fig4_structural_floor` | RQ2/RQ3 | Samples still missed at each width, split into the shrinkable substitution pool vs. the flat structural floor no width reaches | `data/rq2_survivors.csv` |

## Single source of truth

**Every number comes from `results/widened-watchlist.md`** (the one authoritative
measurement — one instrument `detectors/static-helper-scan`, one 79-sample evasion corpus and
85-tool benign corpus, 2026-12-02). Each CSV header names its exact source section. To update a
figure after a re-measurement, **edit the CSV and re-run `render.sh`** — no code change.

> Do not mix in the `detectors/ebpfkit-tiers/` numbers here: that is a *different* instrument and
> corpus (single-parser ebpfkit sweep), reported in `results/ebpfkit-tiers.md`. Keeping one
> instrument per figure is what makes the set comparable.

## Style

- `style.py` is the single style module — identical fonts, sizes, spines, recessive grid, and
  palette across every figure. Import it, call `style.apply()`.
- Palette: Okabe-Ito colorblind-safe subset (`#0072B2` blue, `#D55E00` vermillion, `#009E73`
  green, gray neutral), validated (CVD ΔE PASS, light surface). Blue = detected / static-list
  family; vermillion = evades / false positive; gray = runtime-detector family.
- Conventions: one value axis (never dual-axis); legend present for ≥2 series; every bar is
  direct-labeled (so identity is never color-alone and the low-contrast warning is relieved);
  colored marks carry identity, text stays in ink tokens.

## Files

```
figures/
  data/*.csv        measured inputs (header = source); the only thing to edit
  style.py          shared paper style + palette
  make_figures.py   one function per figure; reads data/, writes out/
  Dockerfile        pinned render environment
  render.sh         build + run (Docker-only, per repo convention)
  out/*.pdf,*.png   generated — regenerate with render.sh
```
