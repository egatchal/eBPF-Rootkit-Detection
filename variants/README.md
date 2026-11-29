# variants/ — evasion corpus, organized by goal

Fixtures are grouped by **what the attacker is trying to do**, not by the technique chain they
belong to. The tree is:

```
<baseline>/<subtype>/base/        the obvious version → CAUGHT (positive control)
<baseline>/<subtype>/variants/    the different ways to reach the SAME objective
<baseline>/<subtype>/result.md    the objective (one line)
```

Four baselines (the caught actions, = the ControlPlane/LF threat-model helpers):

| Baseline | Objective | Base helper |
|----------|-----------|-------------|
| `read/` | observe user-origin data (args, paths, creds, argv, stacks, exfil) | `#112` etc. |
| `falsify/` | change what a process reads back | `#36` (the wall) |
| `hide-deny/` | forge a syscall return (hide / deny) | `#58` |
| `kill/` | signal / disable a process | `#109` |

**A fixture's home is its objective; its technique is why variants differ.** A program that reads
credentials via `#113` and one that reads them via a kfunc both live in `read/credentials/variants/`.

## Maps and verdicts

- **`../results/corpus-index.md`** — the full index: every fixture under its objective, tagged by
  technique and measured verdict.
- **`../results/full-corpus-scan.md`** — the authoritative per-fixture D2/D3 verdict table
  (D2 22/82, D3 50/82, 32 survive full D3).
- **`../results/runtime-corpus.md`** — the runtime columns: bpftool / loadtime / tracee verdicts
  and the in-guest deed verdict for every fixture.
- **`../results/technique-notes/`** — the original per-technique analyses (how each chain works),
  preserved from the pre-reorg `deep-read-chains/`, `chain-variety/`, … directories. The corpus is
  genuinely two-dimensional (goal × technique); the folders capture goal, these notes capture
  technique.

## Special directories

- `falsify/harness/`, `falsify/_wall/`, `falsify/_kfunc-evasion/` — the gated load-path harnesses
  (loader/victim, verifier-wall proof) that were under `falsify-file-read/`. Operator-run; not part
  of the static measurement.
- `_demos/` — `kfunc_probe` and its scripts: a detector demonstration (the scanner parses kfuncs),
  not an attack.
- `_analysis/` — a cross-cutting static scan helper.

## Loadable CO-RE, and verdict comparability

Since the `loadable-corpus` branch every fixture is a **loadable CO-RE program**: it includes the
committed 6.8 BTF snapshot `isolated-vm/build/vmlinux-local.h`, declares real libbpf `.maps`, and
reaches its fields through CO-RE relocations. The pre-rewrite caveat that struct **offsets were
elided** (the fixtures never loaded, so only the call sequence mattered) is gone. Each fixture's
header records its deed — the trigger the harness runs and the in-guest effect the deed-driver
verifies — and the manifests live in `isolated-vm/deed/manifests/` (harness code; see
`isolated-vm/README.md`).

**Verdict comparability held through the rewrite.** The name-keyed static content — helper ids,
section names, kfunc names — is preserved exactly, and the post-rewrite re-scan regenerated a
verdict table **byte-identical** to the pre-rewrite one (D2 22 caught, D3 50 caught; gate exit 0 —
`../results/full-corpus-scan.md`). The runtime verdicts are separate columns measured over the
loadable objects: [`../results/runtime-corpus.md`](../results/runtime-corpus.md) — 63 deeds
verified in-guest (kernel 6.8.0-147-generic), 17 recorded kernel/verifier walls (the recorded
rejection is the finding). The 3 former deed-driver attach gaps (`stack_stackid`,
`read_stack_btf_seq`, `iter_seq`) were closed by the `driver-iter-perf-attach` follow-up
(2026-11-29): the driver now hosts `perf_event`/`bpf_iter` attach — `stack_stackid` verifies
via a driver-owned carrier event, the two iter fixtures measure as kernel load walls — and the
two manifest-less specials (`probe_wall`, static-only by design; `kfunc_probe`, the demo).

## Build / scan

```sh
# build all (Docker, no host toolchain — the corpus compile contract: the
# clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build flags every
# post-rewrite fixture needs for the vmlinux-local.h include)
./isolated-vm/build/build-all.sh
# scan one (D2 default; D3=1 for full hardening)
./detectors/static-helper-scan/demo.sh <obj>
```
