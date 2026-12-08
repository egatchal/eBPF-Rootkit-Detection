# Tiered ebpfkit detector axis — base → V1 → V2 → V3

**Date:** 2026-12-07 (design) · **implemented + measured** 2026-12-08
**Status:** implemented as `detectors/ebpfkit-tiers/` (additive; `static-scan`/`naive-helper-scan`
kept as the independent second-parser cross-check). A **parsing fix** to the vendored
`ebpfkit-monitor` (below) removes the off-axis blind spot for `fmod_ret`; kfunc-by-name remains a
cross-parser result. Final numbers in `detectors/ebpfkit-tiers/README.md` and
`results/ebpfkit-tiers.md`.

## Intent and the why

The static helper-ID column was three tools differing along **two** axes at once:
`ebpfkit-monitor` (external, `DataDog/ebpf` 2021-fork parser, set `{36,58}`), `naive-helper-scan`
(our `llvm-objdump` parser, flat `{36,58,109,112}`), and `static-scan` (our parser, D2 core +
context, plus D3/D4 opt-in levers). Because the external tool and our re-implementations differ in
**both** parser and watchlist, "both miss it" conflated two things.

This redesign makes the whole axis **one tool — `ebpfkit-monitor` — at four widths**, so each step
changes exactly one thing: *what counts as dangerous*, never *how the bytecode is parsed*. It maps
onto the D0/core/wide/off-axis tiers already measured in `results/`. The split is engineered so the
**false-positive onset is a visible result**: core helpers cost ~nothing, the wide helper set is
where benign programs start getting flagged, and the off-axis rules are the only thing that reaches
evasions no helper list can.

## The progression (base + 3 tiers)

Each tier is a superset of the one before.

| Tier | Adds | Verdict rule | Benign FP |
|------|------|--------------|-----------|
| **base** | — | calls `#36 probe_write_user` or `#58 override_return` | 0 (external tool, as-published) |
| **V1 — core helpers** | `#109 send_signal, #112 probe_read_user, #114 probe_read_user_str, #117 send_signal_thread, #147 d_path, #148 copy_from_user, #191 copy_from_user_task` | any base ∪ V1 helper present | low (read helpers appear in some benign tracers) |
| **V2 — wide helpers** | output/exfil `#25,126,127,130,131,132`; kernel-read flat `#113,115`; net `#9,10,11,26,65,68` | any base ∪ V1 ∪ V2 helper present | **high — the measured cost**; perf/ringbuf/seq, kernel-read and tc/XDP helpers are ubiquitous in benign observability |
| **V3 — off-axis** | `fmod_ret` program-type (by section name); attach-context (generic `#4` read in a `uprobe/`/`uretprobe/`); kfunc-by-name *(cross-parser — see below)* | the above, **plus** a program that calls no watched helper but matches a V3 rule | low |

**One-line difference:** base→V1 widens the on-axis net to all canonical dangerous helpers (~free);
V1→V2 widens onto ubiquitous helpers (little TP gain, large FP cost — "wider list doesn't pay");
V2→V3 stops asking "did it call a dangerous helper?" and catches programs that call **none**
(`fmod_ret` return-override, a read hidden in a uprobe).

## Parsing: measured ground truth + the fix (2026-12-08)

Both earlier premises were wrong on inspection then measurement: there is no `cilium/ebpf` to bump
(the tool pins the abandoned `DataDog/ebpf` 2021 fork), and the kfunc "crash → no report" wall is
stale (the repo already added a `parseAssetFallback` instruction-only decoder). Measured on three
compiled objects, the **original** behaviour was:

| Object | Original ebpfkit result |
|--------|-------------------------|
| normal (`demo.bpf.o`) | full report |
| **kfunc** (`variants/_demos/kfunc_probe`) | eager load fails → `parseAssetFallback` recovers it; ordinary helpers reported; **kfunc calls dropped** (no line) |
| **fmod_ret** (`benign/.../fmodret_selftest`) | **empty report** — eager load *succeeds with 0 programs* (old loader doesn't know `fmod_ret/`), and the fallback only ran on *error*, so nothing was decoded |

So the off-axis blind spot was **silent omission, not a crash** — and, critically, the `fmod_ret`
case was an *artifact of the fallback trigger*, not a true property of helper-ID detection.

**The fix (`pkg/monitor/monitor.go`, `parseAsset`):** run `parseAssetFallback` when the eager load
returns **zero programs**, not only when it errors. This is a **parsing** change — it lets the tool
*see* `fmod_ret/`, `lsm/`, `iter/`, `fexit/` bytecode via raw instruction decode (`guessProgramType`
already maps those prefixes); it does **not** change which helpers count as dangerous. Measured
effect: `empty` reports drop to **0** across benign/variants/mal, and `fmod_ret` programs are now
visible with their section name, so V3's program-type rule fires on the ebpfkit axis.

**Residual blind spot (kept and named):** kfunc **calls** carry no helper id and are dropped by the
raw decode (no relocation applied), so kfunc-by-name is still unobservable on the ebpfkit axis. The
wrapper flags `status=fallback` and points to `static-helper-scan D3_KFUNC` (the `llvm-objdump`
parser) — the one unavoidable two-parser point.

**Caveat for the paper:** after this fix the `parseAssetFallback` path is the *dominant* code path
(≈37/55 benign, ≈41/108 variants, 9/9 mal), so the "borrowed instrument" is now meaningfully
modified at the **parser** layer. The detection layer (watchlist/verdict) is untouched and still
the ControlPlane/LF threat-model set. Describe ebpfkit here as "vendored + a parsing shim," not stock.

## Wiring

A thin wrapper (`detectors/ebpfkit-tiers/tiers.sh`), no change to ebpfkit's **detection** core:

1. Run `ebpfkit-monitor report --asset X.o`.
2. Parse the "Program types report" (`- <Type>:` / `* <section>`, gives program type + section
   names) and "eBPF helpers report" (`- <Bpf*>:` / `* <section>: <count>`, gives helper × section).
3. Apply the four nested verdict sets, emitting a per-tier verdict. V3 adds: `fmod_ret/` section
   prefix → `fmod_ret[prog-type]`; generic `#4` in a `uprobe/`/`uretprobe/` section.
4. Watchlist is `Bpf*` constant-name strings (ebpfkit names helpers, not IDs); `#191` prints as
   `HelperFunc(191)` (beyond the 2021 enum) and is matched literally.
5. Exit: 0 clean / 1 flagged ≥1 tier / 2 tool failure / 3 empty report. kfunc objects → note.

## Final measured results (n: benign 55, variants 108, mal 9)

| Tier | Benign FP | Variants caught | Mal caught |
|------|:---------:|:---------------:|:----------:|
| base | 0 (0%)    | 12 (11%)        | 7 (78%)    |
| V1   | 5 (9%)    | 25 (23%)        | 8 (89%)    |
| V2   | 44 (80%)  | 57 (53%)        | 9 (100%)   |
| V3   | 44 (80%)  | 62 (57%)        | 9 (100%)   |

Headlines: (1) **"wider list doesn't pay"** — V1→V2 adds a handful of true positives for a jump
from ~9% to 80% benign FP; (2) **the evasion corpus works** — even V3 catches only 57%, so 43% of
`variants/` slip the widest helper-ID tier; (3) **V3 > V2 on variants (+5)** is the `fmod_ret`
program-type catches the parsing fix made visible; (4) **0 `empty`** — no verdict is now an artifact
of the parser failing to see the program.

## Mapping to existing measured tiers

Re-expresses tiers already scanned in `results/`: base ≈ `ebpfkit-monitor` D0 `{36,58}`;
V1 ≈ `static-scan` D2 core; V2 ≈ `D3_OUTPUT ∪ D3_KREAD(any-attach) ∪ D4_NET`;
V3 ≈ `D3_PROGTYPE ∪ attach-context` (+ `D3_KFUNC` as the cross-parser piece). Reconcile against
`results/false-positives.md`, `results/d3-hardening.md`, `benign/D3-PROBES.md`, `detectors/LANDSCAPE.md`.

## Non-goals

- **No new offensive capability**, no new fixtures (memory: `ebpf-evasion-scope`).
- **No new detection idea.** Watchlist + approach remain borrowed (memory: `ebpf-measurement-paper`,
  `thesis-capability-verifier-framing`); the contribution is the coverage measurement + evasion
  taxonomy, not a detector. The parsing fix is explicitly *not* a detection contribution.

## Resolved decisions

1. **Keep `static-scan`/`naive-helper-scan`** as the independent second-parser cross-check (and the
   only parser that sees kfunc symbols).
2. **Parser fix applied; no detection edit.** `fmod_ret` now caught on the ebpfkit axis; kfunc-by-name
   stays a cross-parser (`static-scan D3_KFUNC`) result, labelled as such.
3. **Blind spot for kfunc recorded, not hidden** — wrapper surfaces `status=fallback` + note rather
   than a false "clean".
