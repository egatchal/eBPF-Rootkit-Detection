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

## Figure basis — fair loadable set (re-measured + validated 2026-12-08)

The `../figures/` set is scored on the **fair loadable denominator** so ebpfkit, load-time and
bpftool share one corpus: the **77 loadable evasion programs** (variants that pass the verifier,
base controls / demos / walls excluded) and the **85 benign tools** (55 `benign/tracing` + 30
`benign/network`). Every object was re-run through `ebpfkit-tiers` per-fixture; the aggregates below
reconcile exactly with the headline table above (loadable is a subset of the 108; the drop is the
non-loadable walls).

**Malicious — ebpfkit over the 77 loadable-evasion set:**

| Tier | base | V1 | V2 | V3 |
|------|:----:|:--:|:--:|:--:|
| caught (of 77) | 11 | 19 | 40 | 45 |
| % | 14% | 25% | 52% | 58% |

**Benign FP — ebpfkit over all 85 (tracing + network):**

| Tier | base | V1 | V2 | V3 |
|------|:----:|:--:|:--:|:--:|
| flagged (of 85) | 0 | 5 | 52 | 52 |
| % | 0% | 6% | 61% | 61% |

(benign/tracing contributes 0/5/44/44; benign/network adds 0/0/8/8. Network datapath tools only
start flagging at V2, when the packet helpers `#9/#10/#26/#65/#68` enter the list.)

**By capability — ebpfkit over the 77 (caught at each tier):**

| Capability (corpus group → watched helper) | n | base | V1 | V2 | V3 | evades V3 |
|---|:--:|:--:|:--:|:--:|:--:|:--:|
| Read memory (`read/` → #112/#113) | 39 | 0 | 3 | 18 | 18 | 21 |
| Forge a return (`hide-deny/` → #58) | 14 | 6 | 7 | 7 | 12 | 2 |
| Network tamper (`network/` → #9/#26) | 10 | 0 | 0 | 6 | 6 | 4 |
| Kill a process (`kill/` → #109) | 9 | 2 | 6 | 6 | 6 | 3 |
| Write user memory (`falsify/` → #36) | 5 | 3 | 3 | 3 | 3 | 2 |
| **Total** | **77** | **11** | **19** | **40** | **45** | **32** |

These per-capability totals match `widened-watchlist.md`'s corpus decomposition (Read 40 / Net 10 /
Forge 15 / Kill 9 / Write 5 over 79 → 39 / 10 / 14 / 9 / 5 over 77). The 32 V3-survivors are the
coverage gap: 18 structural floor (semantic-gap + fragmentation + mixed) + 14 still substitution- or
kfunc-reachable (of which ~2 are kfunc-by-name, invisible to ebpfkit's helper axis).

## Reconciliation with prior tables

Consistent with `d3-hardening.md` (V2 ≈ `D3_OUTPUT ∪ D3_KREAD ∪ D4_NET` FP cost) and the on-axis-D /
off-axis-E spine. V1 ≈ `static-scan` D2 core; base ≈ `ebpfkit-monitor` D0. Benign V2 rose vs the
pre-fix count (39→44) because newly-visible benign `seq`/`iter` tools now flag on output channels —
an honest increase, not a regression.
