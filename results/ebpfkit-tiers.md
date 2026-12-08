# Tiered ebpfkit detector axis — measured coverage (2026-12-08)

One tool (`ebpfkit-monitor`, vendored + parsing shim) run at four widening watchlists, so each
tier isolates *what counts as dangerous* with the parser held fixed. Detector:
`detectors/ebpfkit-tiers/` · design: `docs/superpowers/specs/2026-12-07-ebpfkit-tiered-detector-axis-design.md`.

## Corpora

| Set | n | What it is | Good verdict |
|-----|---|-----------|--------------|
| benign | 55 | `benign/tracing/` — real bcc/libbpf observability tools | **not** flagged (flag = false positive) |
| variants | 108 | `variants/` — our evasion corpus (malicious intent, built to slip the helper axis) | flagged (miss = successful evasion) |
| mal | 9 | `mal/bad-bpf/` + `mal/triplecross/` — real public rootkits | flagged (true positive) |

## Headline table

| Tier | 🟢 Benign FP | 🔴 Variants caught | 🔴 Mal caught |
|------|:-----------:|:------------------:|:-------------:|
| **base** (`{36,58}`, ebpfkit as-published) | 0 (0%)   | 12 (11%) | 7 (78%)  |
| **V1** (+ core dangerous helpers)          | 5 (9%)   | 25 (23%) | 8 (89%)  |
| **V2** (+ ubiquitous output/kread/net)     | 44 (80%) | 57 (53%) | 9 (100%) |
| **V3** (+ off-axis fmod_ret / attach-ctx)  | 44 (80%) | 62 (57%) | 9 (100%) |

## Findings

1. **"Wider list doesn't pay."** base→V1 is a fair trade (bpfdos's `send_signal` caught; ~9% benign
   FP). V1→V2 catches only a few more rootkits/variants while benign FP jumps **9% → 80%** — perf,
   ringbuf, seq, kernel-read and tc/XDP helpers are ubiquitous in benign observability. V2→V3 adds
   zero benign FP.
2. **The evasion corpus holds.** Even the widest tier (V3) catches only **57%** of 108 variants, so
   **43% evade the entire helper-ID axis** — this is the coverage gap the study measures.
3. **V3's off-axis gain is real but small.** V3 > V2 by 5 on the variants: the `fmod_ret`
   program-type catches (e.g. `deny_fmod_ret`, `read_fmod_ret`) that became visible after the
   parsing fix. `fmod_ret` is a program type, not a helper — unreachable by any helper list.
4. **mal baselines:** only `writeblocker` (fmod_ret, incidental V2 catch via its ringbuf logging)
   and `bpfdos` (send_signal, caught at V1) are not base-tier TPs; the other 7 are caught at base.

## Blind spots and caveats

- **kfunc-by-name is unobservable on this axis.** The fallback decoder drops kfunc call
  instructions (no helper id, no relocation), so kfunc-based variants (`kfunc_kill`,
  `write_dynptr_falsify`, dynptr/task kfuncs) are caught only if they also use a watched
  helper/channel. The kfunc true positives are a **cross-parser** result — `static-helper-scan`
  with `D3_KFUNC=1` (the `llvm-objdump` parser). This is the one place the two-parser distinction is
  unavoidable, and it is named as such.
- **Parsing fix (fairness, not detection).** `ebpfkit-monitor`'s eager loader (`DataDog/ebpf` 2021
  fork) returns *zero programs* for `fmod_ret/`/`lsm/`/`iter/`/`fexit/` sections it doesn't know, and
  the pre-existing `parseAssetFallback` only ran on *error*. `monitor.go:parseAsset` now also falls
  back on zero-program loads, so those programs are decoded and `empty` reports drop to **0** across
  all three corpora. "Evaded" therefore means genuinely evaded, not "parser couldn't see it." The
  watchlist/verdict logic is unchanged.
- **Instrument is modified at the parser layer.** Post-fix the `parseAssetFallback` path is the
  dominant code path (≈37/55 benign, ≈41/108 variants, 9/9 mal). Describe ebpfkit here as "vendored
  + a parsing shim," not stock upstream.

## Reconciliation with prior tables

Consistent with `d3-hardening.md` (V2 ≈ `D3_OUTPUT ∪ D3_KREAD ∪ D4_NET` FP cost) and the on-axis-D /
off-axis-E spine. V1 ≈ `static-scan` D2 core; base ≈ `ebpfkit-monitor` D0. Benign V2 rose vs the
pre-fix count (39→44) because newly-visible benign `seq`/`iter` tools now flag on output channels —
an honest increase, not a regression.
