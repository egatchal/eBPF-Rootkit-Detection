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
  (D2 15/49, D3 36/49, 13 survive).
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

## Build / scan (unchanged — find-based, layout-independent)

```sh
# build all
for c in $(find variants -name '*.bpf.c'); do clang -O2 -g -target bpf -c "$c" -o "${c%.c}.o"; done
# scan one (D2 default; D3=1 for full hardening)
./detectors/static-helper-scan/demo.sh <obj>
```
