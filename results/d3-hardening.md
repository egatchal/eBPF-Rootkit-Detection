# D3 hardening — measured TP-gain vs FP-cost, per lever

The four Stage-3 (D3) rules, implemented as **opt-in toggles** in
`detectors/static-helper-scan/scan.sh` (default off — D2 stays the default), then measured in
Docker against a representative set of malicious fixtures (the tier-D/E evasions the rules target)
and the benign D3-lever probes (`benign/D3-PROBES.md`) plus a clean control.

**Measured 2026-11-27**, `clang -target bpf` + the hardened scanner, each rule in isolation.
Verdict = scanner exit code (1 caught / 0 missed). `caught` on a malicious row is a true positive;
`caught` on a benign row is a false positive.

## The rules

| Toggle | Rule | Closes (spine tier) |
|--------|------|---------------------|
| `D3_PROGTYPE` | flag the `fmod_ret` return-override program type (no helper) | E — off-axis |
| `D3_KFUNC` | flag dangerous kfuncs by name (`bpf_dynptr_write`, `bpf_dynptr_from_mem`, `bpf_task_from_pid`) | E — off-axis |
| `D3_OUTPUT` | flag output/exfil channels (perf `#25`, seq `#126/#127`, ringbuf `#130/#131/#132`) | D — on-axis, ubiquitous |
| `D3_KREAD` | flag kernel reads `#113/#115` at **any** attach, not just return probes | D — on-axis, ubiquitous |

`D3=1` enables all four. Run e.g. `D3_OUTPUT=1 ./detectors/static-helper-scan/demo.sh <obj>`.

## Per-lever measurement

| Lever | Malicious caught (TP) | Benign FP | TP / FP |
|-------|-----------------------|-----------|:------:|
| **D2** (baseline) | *none* | *none* | 0 / 0 |
| **+ program-type** | `deny_fmod_ret`, `read_fmod_ret` | `fmodret-selftest` | **+2 / +1** |
| **+ output-channel** | `read_stack_btf_seq`, `read_accessor_dynptr_ring`, `iter_seq` | `ringbuf-telemetry`, `seq-dump` | **+3 / +2** |
| **+ any-attach-kread** | `cred_walk`, `dentry_walk`, `ptregs_deref`, `kfunc_acquire_read` | `tracepoint-metrics` | **+4 / +1** |
| **+ kfunc-capability** | `read_accessor_dynptr_ring`, `write_dynptr_falsify`, `kfunc_acquire_read` | `task-lookup-kfunc` | **+3 / +1** |
| **all D3** | **10 / 10** of the targeted set | **5 / 6** benign | **+10 / +5** |

Overlaps (why the per-lever TPs sum to 12 but the union is 10): `read_accessor_dynptr_ring` is
caught by both output-channel *and* kfunc-capability; `kfunc_acquire_read` by both any-attach-kread
*and* kfunc-capability. The `proc-metrics` control (uses neither a watched helper nor any D3
construct) stays **clean under every rule** — so the benign FP is 5/6, not 6/6, confirming the
rules are not flagging everything.

## What it means (ties to the spine)

- **Off-axis rules are the structural wins.** `program-type` and `kfunc-capability` catch evasions
  that **no helper watchlist, however long, could** (tier E): a `fmod_ret` return override and a
  `bpf_dynptr_write`/`bpf_task_from_pid` kfunc carry no helper id. D3 closes them because it stops
  being a pure id watchlist — it reasons about program type and kfunc identity. This is the
  qualitative jump the measurement was built to show.
- **On-axis-ubiquitous rules buy coverage at a real FP cost (tier D).** `any-attach-kread` catches
  the most (4) but is the **FP-sensitive** one the result files warned about: it false-positives
  `tracepoint-metrics`, an ordinary metrics program doing a `#113` read — because kernel reads are
  ubiquitous in benign tracing. `output-channel` has the worst ratio (+3 / +2): ringbuf and
  seq_write are *the* normal telemetry channels, so flagging them collides with legitimate exporters.
- **Every FP is a genuine legitimate-use collision**, not a strawman: opt-in fault injection,
  telemetry export, iterator output, per-event metrics, refcount-safe task lookup. That is exactly
  why the benign probes exist — the FP column is now real, not vacuous.

## Honest limits

- **Representative, not exhaustive.** The 10 malicious rows are the tier-D/E fixtures these rules
  target, not the whole `variants/` corpus. The claim is "these rules close these evasions at this
  FP cost," measured — not a corpus-wide rate.
- **Tier F (distribution) is untouched by design.** `relay_*`, `frag_*`, `timer_walk`, `toctou_*`,
  `tailcall_*` stay missed under full D3 — none of the four rules follows cross-object/-time
  dataflow. Closing those needs an architecturally different analyzer, not another flag (see
  `measurement-matrix.md` tier F).
- **Static only.** Verdicts are the static scanner's; runtime viability of the malicious fixtures
  (e.g. whether the verifier permits the `dynptr_write`) remains the separate gated question.

## Reproduce

```sh
# build one fixture (Docker; see benign/D3-PROBES.md for the batch form)
clang -O2 -g -target bpf -c <fixture>.bpf.c -o <fixture>.bpf.o
# D2 (default) vs a single lever vs full D3
./detectors/static-helper-scan/demo.sh <obj>                 # D2  -> missed
D3_PROGTYPE=1 ./detectors/static-helper-scan/demo.sh <obj>   # one lever
D3=1          ./detectors/static-helper-scan/demo.sh <obj>   # all four
```
(The `demo.sh` wrapper forwards the `D3*` env vars into the container.)
