# ebpfkit-tiers — one parser, four widening verdicts (base → V1 → V2 → V3)

The static helper-ID detection axis expressed as **a single tool at four watchlist widths**, all
driving the vendored `ebpfkit-monitor` static-analysis parser. Each tier changes only *what counts
as dangerous*, never *how the bytecode is parsed* — so a difference between tiers is attributable to
the **rule**, not the parser. (Contrast `static-helper-scan` / `naive-helper-scan`, which use a
*different* `llvm-objdump` parser — kept as an independent second-parser cross-check, see
`../LANDSCAPE.md`.)

Design + rationale: `docs/superpowers/specs/2026-12-07-ebpfkit-tiered-detector-axis-design.md`.

## The tiers

Each tier is a superset of the one before. Verdict = any watched helper present (plus, at V3, the
off-axis rules). Helpers matched by ebpfkit's printed `Bpf*` name.

| Tier | Adds (id → ebpfkit name) | Benign FP profile |
|------|---------------------------|-------------------|
| **base** | `36 BpfProbeWriteUser`, `58 BpfOverrideReturn` | 0 — ebpfkit as-published |
| **V1 — core** | `109 BpfSendSignal`, `112 BpfProbeReadUser`, `114 BpfProbeReadUserStr`, `117 BpfSendSignalThread`, `147 BpfDPath`, `148 BpfCopyFromUser`, `191 HelperFunc(191)`¹ | low — read helpers (`#112/#114`) appear in some benign tracers |
| **V2 — wide** | output `25 BpfPerfEventOutput, 126 BpfSeqPrintf, 127 BpfSeqWrite, 130 BpfRingbufOutput, 131 BpfRingbufReserve, 132 BpfRingbufSubmit`; kernel-read `113 BpfProbeReadKernel, 115 BpfProbeReadKernelStr`; net `9 BpfSkbStoreBytes, 10 BpfL3CsumReplace, 11 BpfL4CsumReplace, 26 BpfSkbLoadBytes, 65 BpfXdpAdjustTail, 68 BpfSkbLoadBytesRelative` | **high — the FP onset.** These are ubiquitous in benign observability. |
| **V3 — off-axis** | `fmod_ret` program-type (flagged by `fmod_ret/` **section name**); attach-context: generic read `4 BpfProbeRead` only inside a `uprobe/`/`uretprobe/` section | low |

¹ `#191` (`copy_from_user_task`) is beyond ebpfkit's 2021 helper enum (max id 165) so it prints as
the literal `HelperFunc(191)`, which the wrapper also matches. Inferred from the enum.

### The one off-axis rule V3 *cannot* run on this axis: kfunc-by-name

kfunc **calls** carry no helper id and are dropped by the fallback decoder (no relocation applied),
so kfunc-by-name (`bpf_dynptr_write`, `bpf_dynptr_from_mem`, `bpf_task_from_pid`) is unobservable
through ebpfkit. The wrapper flags `status=fallback` and points at `static-helper-scan D3_KFUNC`
(the `llvm-objdump` parser) — the single unavoidable two-parser point. kfunc-based variants are
caught here only if they *also* use a watched helper/channel.

## Ground truth + the parsing fix (measured 2026-12-08)

This repo's `ebpfkit-monitor` is **not** stock upstream: `pkg/monitor/monitor.go` adds a
`parseAssetFallback` instruction-only decoder. Original behaviour, and the fix applied:

| Object | Original | After the fix |
|--------|----------|---------------|
| normal (`demo.bpf.o`) | full report | unchanged |
| **kfunc** (`kfunc_probe`) | eager load fails → fallback recovers ordinary helpers; **kfunc calls dropped** | unchanged (kfunc still dropped — the residual blind spot) |
| **fmod_ret** (`fmodret_selftest`) | **empty report** (eager load succeeds with 0 programs; fallback only ran on *error*) | **visible** — `fmod_ret/...` program + helpers reported, caught at V3 |

**Fix:** `parseAsset` now runs the fallback when the eager load yields **zero programs**, not only on
error — so `fmod_ret/`, `lsm/`, `iter/`, `fexit/` sections the 2021 loader drops are decoded by raw
instructions. This is a **parsing** change only (what the tool can *see*), not a change to what
counts as dangerous. Effect: `empty` reports → **0** everywhere; `fmod_ret` evasions now caught at
V3 instead of being invisible. Caveat: the fallback is now the *dominant* code path, so the parser
layer here is meaningfully modified from stock (the detection layer is not).

## Results (measured 2026-12-08; see `../../results/ebpfkit-tiers.md`)

n: benign `benign/tracing` = 55 · variants (evasion corpus) = 108 · mal baselines (bad-bpf +
triplecross) = 9.

| Tier | 🟢 Benign FP | 🔴 Variants caught | 🔴 Mal caught |
|------|:-----------:|:------------------:|:-------------:|
| **base** | 0 (0%)   | 12 (11%) | 7 (78%)  |
| **V1**   | 5 (9%)   | 25 (23%) | 8 (89%)  |
| **V2**   | 44 (80%) | 57 (53%) | 9 (100%) |
| **V3**   | 44 (80%) | 62 (57%) | 9 (100%) |

Reading:
- **"Wider list doesn't pay."** base→V1 is a fair trade (real TPs, ~9% FP). V1→V2 catches only a few
  more and flags **80%** of benign observability tools. V2→V3 adds no benign FP.
- **The evasion corpus does its job.** Even the widest tier (V3) catches only **57%** of the 108
  variants — 43% slip the entire helper-ID axis.
- **V3 > V2 on variants (+5)** is the `fmod_ret` program-type catches the parsing fix exposed.
- **0 `empty`** — no verdict is an artifact of the parser failing to see the program; "evaded" now
  means genuinely evaded.
- **Reconciliation:** consistent with `../../results/d3-hardening.md` (`D3_OUTPUT` FP cost) and the
  on-axis-D / off-axis-E spine. `fmodret-selftest` is a `static-scan D3_PROGTYPE` FP *and* an
  ebpfkit-tiers V3 catch (benign fmod_ret selftest) — both parsers now see it.

## Run

```sh
detectors/ebpfkit-tiers/demo.sh                 # default: ../fixtures/demo.bpf.o
detectors/ebpfkit-tiers/demo.sh <path-to.o>     # builds the image on first use
```

Docker only (build context `detectors/`; mirrors `detectors/Dockerfile`'s build stage so the parser
is byte-identical to the `ebpfkit-monitor` column, including the parsing fix). Output: one block per
object with a per-tier verdict, plus a machine-readable `TIERS\t…` trailer for batch tabulation.
Exit: `0` clean · `1` flagged ≥1 tier · `2` ebpfkit failure · `3` empty report.

## Limits

- **Pure ebpfkit axis by design.** The kfunc-by-name true positives are deliberately *not* smuggled
  in from the other parser; the wrapper flags the blind spot and points at `static-helper-scan`.
- **Not a new detector / not a contribution.** Approach + watchlist are borrowed (LF eBPF Security
  Threat Model); this re-expresses the measured D0/core/wide/off-axis tiers as one tool. The parsing
  fix is a fairness fix, not a detection idea.
- **Tier F (cross-object/-time distribution) untouched** — as with every helper-ID tier.
