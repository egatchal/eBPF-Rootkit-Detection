# figures/ — reproducible paper figures

Publication-grade figures, rendered from data by one script so the set is **uniform** (one style
module) and **reproducible** (one command, in Docker, no host Python).

One detector, the helper list swept across **four versions** of increasing breadth, scored over
the full attack corpus:

| Version | Watched set |
|---|---|
| **base** | `{#36, #58}` — the shipped external tool (2 helpers) |
| **V1 core** | base + the 9-helper threat-model set + attach-context rules |
| **V2 extended** | V1 + ubiquitous channels: output (`#25/126/127/130-132`), any-attach kernel-read (`#113/115`), network datapath (`#9/10/11/26/65/68`) |
| **V3 structural** | V2 + non-helper rules: `fmod_ret` program-type, kfunc-by-name |

## Regenerate

```sh
figures/render.sh            # build pinned image, render out/*.pdf + out/*.png
python figures/derive_data.py   # (re)derive data/*.csv from the measurements
```

`derive_data.py` is **not** required at render time — the CSVs are committed; run it only after a
re-measurement, then `render.sh`.

## The figures

| File | RQ | Shows |
|------|----|-------|
| `fig1_capability_escape` | RQ1 | Per capability, attacks detected (by the widest version) vs. that evade every version — reads leak; write/forge/kill are nearly forced onto a monitored helper |
| `fig2_coverage` | RQ2 | Attacks detected at each of the 4 versions (of 90) |
| `fig3_tradeoff` | RQ3 | Coverage vs. benign false-positive cost as the list widens |
| `fig4_coverage_heatmap` | RQ2 | **Main text.** Compact capability × version coverage heatmap (caught/total, shaded) — the MITRE-coverage-style summary |
| `fig5_attack_matrix` | RQ2 | **Appendix.** Every attack built × the 4 versions — the first version (if any) that detects each sample, grouped by capability; empty rows = the structural floor no version reaches |
| `fig6_cross_detector` | RQ2 | All detectors — static (ebpfkit-monitor, static v1, static v2) **and** runtime (load-time, bpftool) — on the fair common loadable set (63), stacked into detected / substitution-missed / the constant structural floor |

## Data provenance

Derived by `derive_data.py` (auditable; each CSV header names its source):

- **Malicious coverage** — `results/static-verdicts-pre-rewrite.tsv` (per-fixture D2/D3 verdict,
  the authoritative static scan) classified into the 4 versions using the `{#36,#58}` subset and
  the per-rule attribution in `results/full-corpus-scan.md`; the network variants are scored
  directly (`static-scan` + `D4_NET`, 2026-12-08) since they post-date the TSV. 90 attack fixtures
  (2 non-attack demos excluded).
- **Benign false positives** — `benign/tracing` (55 libbpf-tools) re-scanned per version
  (2026-12-08); base via `ebpfkit-monitor`. **Caveat:** the 30 benign *network* tools aren't built
  locally, so V2/V3 benign FP here is tracing-only; the 85-tool merged figure is in
  `results/widened-watchlist.md` (fully-widened = 61%).

**`fig6` (all detectors incl. runtime)** uses a different, necessary basis: the **fair common
loadable set (63)** from `results/cross-detector.md`. Runtime detectors (load-time, bpftool) only
verdict programs that pass the verifier, so comparing them to a pre-load static scan over the full
corpus is apples-to-oranges; the 63-set is the one honest cross-detector denominator. That is why
`fig6`'s counts (static v2 = 38/63) differ from `fig2`'s (V3 = 57/90) — different, clearly-labelled
corpora on purpose.

> Instrument is the `static-scan` llvm-objdump helper scanner (base via `ebpfkit-monitor`), the
> same one behind `widened-watchlist.md`. The 4-version split refines that file's 3 stages by
> separating V2 (helper-widening) from V3 (off-axis). Do not mix in `ebpfkit-tiers` numbers
> (different parser; `results/ebpfkit-tiers.md`).

## Style

`style.py` is the single style module — identical fonts, sizes, spines, recessive grid, palette.
Palette: Okabe-Ito colorblind-safe subset (validated, light surface); blue = detected, vermillion
= evades/false-positive. One value axis per figure; every bar direct-labeled.

## Files

```
figures/
  data/*.csv        derived inputs (header = source)
  derive_data.py    builds data/ from results/ + variants/ (run after a re-measurement)
  style.py          shared paper style + palette
  make_figures.py   one function per figure; reads data/, writes out/
  Dockerfile        pinned render environment
  render.sh         build + run (Docker-only)
  out/*.pdf,*.png   generated — regenerate with render.sh
```
