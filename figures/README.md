# figures/: reproducible paper figures

Publication-grade figures, rendered from data by one script so the set is **uniform** (one style
module) and **reproducible** (one command, in Docker, no host Python).

**One basis for every figure, external detectors only.** The **execution-verified attack-level set**:
**62 attacks** that are each verified to perform their malicious goal in-guest, and **85 benign
tools**. Multi-program fragmentation chains are scored as **one attack that evades only if every leg
evades**: a real detector enumerates all loaded programs, so a dispatcher whose payload uses a
watched helper is caught. The only "static" instrument is the *external* tool `ebpfkit-monitor`
(vendored + a parsing shim) run at four widening watchlists, **base → V1 → V2 → V3**: plus the two in-kernel
helper-ID inspectors (**load-time**, post-load **bpftool**). No in-repo `static-helper-scan`. Full basis
definition: [`../results/deed-positive-corpus.md`](../results/deed-positive-corpus.md).

## Regenerate

```sh
figures/render.sh    # build pinned image, render out/*.pdf + out/*.png
```

## The figures

| File | RQ | Shows |
|------|----|-------|
| `fig1_capability` | RQ1 | Per capability, attacks detected by the widest external list (ebpfkit V3) vs. that evade, reads leak most; write/forge/kill are nearly forced onto a watched helper |
| `fig2_coverage` | RQ2 | Detection coverage per **external** detector, ebpfkit at four widths (base→V1→V2→V3) **and** the two in-kernel helper-ID inspectors (load-time, post-load bpftool), all of 62 |
| `fig3_tradeoff` | RQ3 | Evasion coverage (of 62) vs. benign false-positive cost (of 85) as the one helper list widens; the V1→V2 step is the inflection (27→55% coverage, 6→61% FP) |
| `fig4_floor` | RQ2/RQ3 | Attacks still missed at each width, split into the shrinkable substitution pool vs. the flat set (12) no width reaches |
| `fig5_technique` | RQ2 | **Attack-type breakdown** (substitution / fragmentation / semantic-gap / mixed), detected by V3 vs. evades, fragmentation is now mostly **detected**, because an attack is caught if any leg uses a watched helper |
| `fig6_class_by_detector` | RQ2 | Evasion class detected vs. evades, as small multiples, one panel per detector |
| `fig7_capability_by_detector` | RQ2 | Capability detected vs. evades, as small multiples, one panel per detector |

## Data provenance

Every number is from the external-instrument measurement over the execution-verified attack-level set,
re-measured and validated on **2026-12-08** (see
[`../results/deed-positive-corpus.md`](../results/deed-positive-corpus.md) and
[`../results/ebpfkit-tiers.md`](../results/ebpfkit-tiers.md)). Each CSV header names its exact source.

Headline numbers (of 62 attacks):
- Coverage: ebpfkit base **9** · V1 **17** · V2 **34** · V3 **39** · load-time **9** · bpftool **9**.
  (load-time and bpftool enumerate every program of the object, so on the loadable set they
  equal the ebpfkit `base` watchlist; re-measured 2026-12-09.)
- Trade-off: evasion detected 15 → 28 → 57 → 65% · benign FP 0 → 6 → 61 → 61% (of 85).
- Capability (detected by V3 / evades): read 16/17 · forge 12/1 · write 3/1 · kill 4/0 · network 4/4.
- Structural floor = **12** (semantic-gap 5 + fragmentation 2 + mixed 5), flat at every width.
- Attack type (detected / evades): substitution 34/11 · fragmentation 5/2 · semantic-gap 0/5 · mixed 0/5.

> **Two things make these honest.** (1) Every attack is **execution-verified**: proven to perform its
> goal in-guest; recorded-negatives ("the dummy survives") are excluded. (2) Fragmentation is scored
> at the **attack level**: a chain that tail-calls or relays into a program using a watched helper is
> **detected**, not an evasion. ebpfkit is kfunc-blind, so V3 (38) sits below a kfunc-capable scanner.
> Do not reintroduce `static-helper-scan` or count per-program fragments as independent evasions.

## Style

`style.py` is the single style module, identical fonts, sizes, spines, recessive grid, palette.
Palette: Okabe-Ito colorblind-safe subset (validated, light surface); blue = detected / ebpfkit
family, vermillion = evades / false-positive, gray = in-kernel helper-scan family (load-time / post-load). One value axis per figure;
every bar direct-labeled.

## Files

```
figures/
  data/*.csv        measured inputs (header = source); the only thing to edit
  style.py          shared paper style + palette
  make_figures.py   one function per figure; reads data/, writes out/
  Dockerfile        pinned render environment
  render.sh         build + run (Docker-only)
  out/*.pdf,*.png   generated, regenerate with render.sh
```
