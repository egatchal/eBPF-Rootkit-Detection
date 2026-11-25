# mal/ - drop-in malicious samples (untrusted, gitignored)

`isolated-vm/test-suite.sh` (and `./run-detectors.sh`) auto-collect everything here as **MALICIOUS**
targets, the mirror of `benign/`. To add a rootkit: drop it in `mal/<name>/` as either

- a prebuilt `<name>.bpf.o` (best for complex / CO-RE rootkits), or
- a single `<name>.bpf.c` (auto-compiled in Docker with `clang -O2 -g -target bpf -c`, like benign).

A `.bpf.o` wins if both exist. A `.bpf.c` that fails to compile (e.g. needs CO-RE headers the simple step
lacks) is reported as `error` for that target - never silently skipped. `--mal <path>` is additive.

Everything here is **untrusted and gitignored** (`.gitignore` keeps only this README), so samples are
never committed or pushed. Collecting a sample only runs the static detectors on the object; the live
run (`--vm`, loading it in the guest) remains the gated, operator-run step.

Candidate samples: see `../rootkits/CANDIDATES.md`.
