# Tiered ebpfkit detector axis, measured coverage (2026-12-08)

One tool (`ebpfkit-monitor`, vendored + parsing shim) run at four widening watchlists, so each
tier isolates *what counts as dangerous* with the parser held fixed. Detector:
`detectors/ebpfkit-tiers/` · design: `docs/superpowers/specs/2026-12-07-ebpfkit-tiered-detector-axis-design.md`.

## Corpora

| Set | n | What it is | Good verdict |
|-----|---|-----------|--------------|
| benign | 55 | `benign/tracing/`, real bcc/libbpf observability tools | **not** flagged (flag = false positive) |
| variants | 108 | `variants/`, our evasion set (malicious intent, built to slip the helper axis) | flagged (miss = successful evasion) |
| mal | 9 | `mal/bad-bpf/` + `mal/triplecross/`, real public rootkits | flagged (true positive) |

> **Baselines expanded 2026-12-08** to **13 scanned objects** (+ pamspy, hide_ebpf, boopkit×2, see
> [`baseline-rootkits.md`](baseline-rootkits.md)). The headline `mal 9` table below is the original
> snapshot; all 13 are re-scored on the external `ebpfkit-tiers` instrument (the shim's
> `parseAssetFallback` decodes the modern CO-RE objects stock `ebpfkit-monitor` cannot), **no
> `static-scan` is used**. Coverage: base 9 / V1 10 / V2 12 / V3 12 of the 12 parseable programs; the
> one off-axis blind spot is an XDP backdoor (boopkit `pr0be.xdp`, like TripleCross's XDP C2). Key new
> result: **pamspy (credential exfil) evades base/V1**: its generic `#4` read in a uprobe is caught
> only at V2 (ringbuf output) / V3 (uprobe-context read), the read/exfil substitution the synthetic
> attack set predicts.

## Headline table

| Tier | 🟢 Benign FP | 🔴 Variants caught | 🔴 Mal caught |
|------|:-----------:|:------------------:|:-------------:|
| **base** (`{36,58}`, ebpfkit as-published) | 0 (0%)   | 12 (11%) | 7 (78%)  |
| **V1** (+ core dangerous helpers)          | 5 (9%)   | 25 (23%) | 8 (89%)  |
| **V2** (+ ubiquitous output/kread/net)     | 44 (80%) | 57 (53%) | 9 (100%) |
| **V3** (+ off-axis fmod_ret / attach-ctx)  | 44 (80%) | 62 (57%) | 9 (100%) |

## Findings

1. **"Wider list doesn't pay."** base→V1 is a fair trade (bpfdos's `send_signal` caught; ~9% benign
   FP). V1→V2 catches only a few more rootkits/variants while benign FP jumps **9% → 80%**: perf,
   ringbuf, seq, kernel-read and tc/XDP helpers are ubiquitous in benign observability. V2→V3 adds
   zero benign FP.
2. **The evasion set holds.** Even the widest tier (V3) catches only **57%** of 108 variants, so
   **43% evade the entire helper-ID axis**: this is the coverage gap the study measures.
3. **V3's off-axis gain is real but small.** V3 > V2 by 5 on the variants: the `fmod_ret`
   program-type catches (e.g. `deny_fmod_ret`, `read_fmod_ret`) that became visible after the
   parsing fix. `fmod_ret` is a program type, not a helper, unreachable by any helper list.
4. **mal baselines:** only `writeblocker` (fmod_ret, incidental V2 catch via its ringbuf logging)
   and `bpfdos` (send_signal, caught at V1) are not base-tier TPs; the other 7 are caught at base.

## Blind spots and caveats

- **kfunc-by-name is unobservable on this axis.** The fallback decoder drops kfunc call
  instructions (no helper id, no relocation), so kfunc-based variants (`kfunc_kill`,
  `write_dynptr_falsify`, dynptr/task kfuncs) are caught only if they also use a watched
  helper/channel. The kfunc true positives are a **cross-parser** result, `static-helper-scan`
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

## Figure basis, execution-verified, attack-level set (2026-12-08)

The `../figures/` set is scored on the **execution-verified attack-level set**: **62 attacks**, each
verified to perform its malicious goal in-guest, with multi-program fragmentation chains collapsed to
one attack that evades only if *every* leg evades. Full definition, the 8 newly VM-verified deeds,
the exclusions, and the per-attack taxonomy are in
[`deed-positive-corpus.md`](deed-positive-corpus.md). (The per-sample `ebpfkit-tiers-persample.tsv`
and the 108-variant headline table above are unchanged; the figures use this execution-verified subset.)

**Malicious, ebpfkit over the 62 attack-units:**

| Tier | base | V1 | V2 | V3 |
|------|:----:|:--:|:--:|:--:|
| caught (of 62) | 9 | 17 | 34 | 39 |
| % | 15% | 27% | 55% | 63% |

Runtime over the same 62: **load-time 9, bpftool 9**. Both enumerate every program in each loaded
object (the whole-object fix: an earlier version scored only the first program and undercounted at
8 and 7), so each catches the same 9 as base. The widening beyond base is a property of the external
list, not of what loads, so neither runtime point reaches past base on this attack set.

**Benign FP, ebpfkit over all 85 (tracing + network), UNCHANGED by the deed restriction:**

| Tier | base | V1 | V2 | V3 |
|------|:----:|:--:|:--:|:--:|
| flagged (of 85) | 0 | 5 | 52 | 52 |
| % | 0% | 6% | 61% | 61% |

(benign/tracing 0/5/44/44 + benign/network 0/0/8/8. ebpfkit static-scans every benign tool regardless
of any deed, so this is identical to the loadable-set measurement.)

**By capability, ebpfkit over the 62 (detected by the widest list V3 / evades):**

| Capability (→ watched helper) | n | detected (V3) | evades |
|---|:--:|:--:|:--:|
| Read memory (→ #112/#113) | 33 | 16 | 17 |
| Forge a return (→ #58) | 13 | 12 | 1 |
| Kill a process (→ #109) | 4 | 4 | 0 |
| Write user memory (→ #36) | 4 | 3 | 1 |
| Network tamper (→ #9/#26) | 8 | 4 | 4 |
| **Total** | **62** | **39** | **23** |

**By attack type (evasion-taxonomy root, detected / evades at V3):**

| Root | detected | evades | total |
|---|:--:|:--:|:--:|
| Substitution (R1) | 34 | 11 | 45 |
| Fragmentation (R3) | 5 | 2 | 7 |
| Semantic-gap (R2) | 0 | 5 | 5 |
| Mixed | 0 | 5 | 5 |

The 23 V3-survivors = 12 never caught by any watchlist (semantic-gap 5 + fragmentation 2 + mixed 5,
unreachable by any width) + 11 substitution (an unwatched sibling / output id / program type a wider
list could chase, incl. about 2 kfunc-by-name ebpfkit cannot name). **Fragmentation is mostly
detected** (5 of 7): scored at the
attack level, a chain is caught whenever any leg uses a watched helper.

## Reconciliation with prior tables

Consistent with `archive/d3-hardening.md` (V2 ≈ `D3_OUTPUT ∪ D3_KREAD ∪ D4_NET` FP cost) and the on-axis-D /
off-axis-E spine. V1 ≈ `static-scan` D2 core; base ≈ `ebpfkit-monitor` D0. Benign V2 rose vs the
pre-fix count (39→44) because newly-visible benign `seq`/`iter` tools now flag on output channels,
an honest increase, not a regression.
