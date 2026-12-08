# figures/ — reproducible paper figures

Publication-grade figures, rendered from data by one script so the set is **uniform** (one style
module) and **reproducible** (one command, in Docker, no host Python).

**One basis for every figure:** the fair loadable set of **79 evasion programs** (and 85 benign
tools), from `results/widened-watchlist.md` — the single authoritative measurement, scored under
every detector on one denominator. No figure uses a different corpus.

## Regenerate

```sh
figures/render.sh    # build pinned image, render out/*.pdf + out/*.png
```

## The figures

| File | RQ | Shows |
|------|----|-------|
| `fig1_capability` | RQ1 | Per capability, programs detected (by the widest list) vs. that evade — reads leak; write/forge/kill are nearly forced onto a monitored helper |
| `fig2_coverage` | RQ2 | Detection coverage per detector — the static helper list at three widths **and** the two runtime detectors (load-time, bpftool), all of 79 |
| `fig3_tradeoff` | RQ3 | Coverage (substitution evasions detected) vs. benign false-positive cost as the list widens |
| `fig4_structural_floor` | RQ2/RQ3 | Programs still missed at each width, split into the shrinkable substitution pool vs. the flat structural floor (18) no width reaches |
| `fig5_detectors` | RQ2 | **External detectors only** — the external `ebpfkit-monitor` at four watchlist widths (base→V1→V2→V3) + the two runtime detectors (load-time, bpftool), one loadable-evasion denominator (n=77). No in-repo `static-scan`. ebpfkit V3=45 < static-scan's old D3=49 because ebpfkit is kfunc-blind (data: `detectors/ebpfkit-tiers` + `results/runtime-*`). |

## Data provenance

Every number is from **`results/widened-watchlist.md`** (2026-12-02), the one authoritative
measurement: one helper list widened in stages (`ebpfkit-monitor` → core → extended) plus the
runtime detectors, scored over 79 loadable evasion programs and 85 benign production tools. Each CSV
header names its exact source line.

Headline numbers:
- Coverage (of 79): ebpfkit-monitor 12 · core 24 · extended 49 · load-time 11 · bpftool 10.
- Trade-off: substitution detected 20 → 39 → 80% · benign FP 0 → 9 → 61% (of 85).
- Capability (detected/evades): read 21/19 · network 6/4 · write 3/2 · forge 13/2 · kill 6/3.
- Structural floor = 18 (semantic-gap 6 + fragmentation 9 + mixed 3), flat at every width.

> The 79-program loadable set is the honest cross-detector denominator (runtime detectors only
> verdict programs that pass the verifier). Do not reintroduce the 82/90-fixture static corpus or
> the older 63-fixture set — mixing denominators is apples-to-oranges.

## Style

`style.py` is the single style module — identical fonts, sizes, spines, recessive grid, palette.
Palette: Okabe-Ito colorblind-safe subset (validated, light surface); blue = detected / static
family, vermillion = evades / false-positive, gray = runtime family. One value axis per figure;
every bar direct-labeled.

## Files

```
figures/
  data/*.csv        measured inputs (header = source); the only thing to edit
  style.py          shared paper style + palette
  make_figures.py   one function per figure; reads data/, writes out/
  Dockerfile        pinned render environment
  render.sh         build + run (Docker-only)
  out/*.pdf,*.png   generated — regenerate with render.sh
```
