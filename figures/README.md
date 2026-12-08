# figures/ — reproducible paper figures

Publication-grade figures, rendered from data by one script so the set is **uniform** (one style
module) and **reproducible** (one command, in Docker, no host Python).

**One basis for every figure, external detectors only.** The fair loadable set of **77 evasion
programs** (and **85 benign tools**). The only "static" instrument is the *external* tool
`ebpfkit-monitor` (vendored + a parsing shim) run at four widening watchlists — **base → V1 → V2 →
V3** — plus the two runtime detectors (**load-time**, **bpftool**). There is **no** in-repo
`static-helper-scan`. Every figure uses this one denominator; no figure uses a different corpus.

## Regenerate

```sh
figures/render.sh    # build pinned image, render out/*.pdf + out/*.png
```

## The figures

| File | RQ | Shows |
|------|----|-------|
| `fig1_capability` | RQ1 | Per capability, programs detected by the widest external list (ebpfkit V3) vs. that evade — reads leak most; write/forge/kill are nearly forced onto a watched helper |
| `fig2_coverage` | RQ2 | Detection coverage per **external** detector — ebpfkit at four widths (base→V1→V2→V3) **and** the two runtime detectors (load-time, bpftool), all of 77 |
| `fig3_tradeoff` | RQ3 | Evasion coverage (of 77) vs. benign false-positive cost (of 85) as the one helper list widens base→V3; the V1→V2 step is the inflection |
| `fig4_structural_floor` | RQ2/RQ3 | Programs still missed at each width, split into the shrinkable substitution pool vs. the flat structural floor (18) no width reaches |

## Data provenance

Every number is from the external-instrument measurement, re-measured and validated per-fixture on
**2026-12-08**:

- **Malicious + benign coverage:** [`results/ebpfkit-tiers.md`](../results/ebpfkit-tiers.md) —
  `ebpfkit-monitor` at four watchlists over the loadable-evasion set and the benign corpus. The
  per-fixture tally was re-run and reconciles exactly with that doc's aggregates (variants 12/25/57/62
  over the full corpus; **11/19/40/45 over the 77 loadable-evasion set**; benign **0/5/52/52 over 85**).
- **Runtime detectors:** [`results/runtime-corpus.tsv`](../results/runtime-corpus.tsv) +
  [`results/runtime-new-fixtures.tsv`](../results/runtime-new-fixtures.tsv) (6.8 guest) — load-time 10,
  bpftool 9 over the same 77.
- **Taxonomy floor (fig4):** the structural floor (18 = semantic-gap 6 + fragmentation 9 + mixed 3) is
  the corpus-taxonomy constant from [`results/widened-watchlist.md`](../results/widened-watchlist.md),
  uncatchable by any helper width.

Each CSV header names its exact source line.

Headline numbers:
- Coverage (of 77): ebpfkit base 11 · V1 19 · V2 40 · V3 45 · load-time 10 · bpftool 9.
- Trade-off: evasion detected 14 → 25 → 52 → 58% · benign FP 0 → 6 → 61 → 61% (of 85).
- Capability (detected by V3 / evades): read 18/21 · forge 12/2 · network 6/4 · kill 6/3 · write 3/2.
- Structural floor = 18 (semantic-gap 6 + fragmentation 9 + mixed 3), flat at every width.

> **ebpfkit is kfunc-blind.** V3 (45) sits below what a kfunc-capable scanner would reach, because
> removing `static-helper-scan` removes the only kfunc-by-name detector. This is the honest cost of an
> external-only instrument and is stated in the paper. Do not reintroduce `static-helper-scan`, the
> 79/82/90-fixture static corpora, or the 63-fixture set — mixing instruments or denominators is
> apples-to-oranges.

## Style

`style.py` is the single style module — identical fonts, sizes, spines, recessive grid, palette.
Palette: Okabe-Ito colorblind-safe subset (validated, light surface); blue = detected / ebpfkit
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
