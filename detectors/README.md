# detectors/

Helper-based eBPF rootkit detectors under test.

For each detector, record **how it decides** that a program is malicious — which helper
functions it flags and what rule triggers a detection. These notes form the baseline the
evasion variants are built against.

## Set up so far

### ebpfkit-monitor (G. Fournier) — ready to run

- `ebpfkit-monitor/` — vendored source (cloned from
  <https://github.com/Gui774ume/ebpfkit-monitor>, nested `.git` removed).
- `ebpfkit-monitor/DETECTION-NOTES.md` — **how it decides**, and the flagged helpers.
  Summary: its static-analysis mode disassembles an ELF, records every helper `call`
  instruction by the helper ID in its immediate, and lets you query which programs use a
  given helper. No hardcoded blocklist; `bpf_probe_write_user` (`BpfProbeWriteUser`) and
  `bpf_override_return` (`BpfOverrideReturn`) are the canonical suspicious ones.
- `Dockerfile` — builds the static-analysis binary (no kernel/root needed).
- `ENVIRONMENT.md` — build + run instructions, including a validated known-positive run.
- `analyze.sh` / `analyze.ps1` — one-shot wrappers: analyze a `.o`, building the image on
  first use.
- `fixtures/` — `demo.bpf.*`, a known-positive object used to validate the pipeline.

Quick start (from this directory):

```sh
docker build -t ebpfkit-monitor .
docker run --rm -v "$PWD/fixtures:/samples:ro" ebpfkit-monitor report --asset /samples/demo.bpf.o
```

### bpftool and Tracee: now VM modes

The old WSL2 privileged-container demos (`detectors/bpftool/`, `detectors/tracee/`) were retired.
Both detectors run in the disposable VM: `./isolated-vm/test.sh bpftool <target>` and
`./isolated-vm/test.sh tracee <target>` (see `../isolated-vm/README.md`). Their recorded WSL2-era
findings (bpftool `prog show` enumeration blind spot + per-case load table; Tracee benign
`security_bpf`-but-no-signature result) are preserved in `../isolated-vm/README.md`
("Historical result: WSL2-era demos").

One front door for all detectors: `./isolated-vm/test.sh <static-scan|ebpfkit-monitor|bpftool|tracee|loadtime> <case|path.o>`.

## Still to study

Surveyed candidate detectors (classes, VM needs, effort-to-add) are in
[`CANDIDATES.md`](CANDIDATES.md). Headline: pure static helper-based detectors are rare; the two
highest-value additions are an **independent static ELF helper scanner** (low effort, no VM,
tests evasion generality) and a **load-time helper-ID monitor** (the Datadog primitive, reuses the
VM, would catch the kfunc-parser-poison evasion).

- ~~Datadog Security Labs detection primitives (reference [2])~~ — reviewed; it's a **load-time**
  helper-capture technique (kprobe `check_helper_call` / LSM `security_bpf_prog`), closed-source.
  Captured in `CANDIDATES.md` as candidate #3.
- ~~Run the two stubbed detectors (bpftool, Tracee) end-to-end~~ — **done 2026-11-22**;
  per-case outcomes recorded in `../benign/CASES.md`.
- Others identified during Week 6 — see `CANDIDATES.md`.

## Isolated live testbed (`../isolated-vm/`)

bpftool and Tracee also run inside a **disposable kernel-6.8 KVM guest** (no route out), where
`bpf_override_return` is loadable (unlike WSL2). Plumbing is validated against **benign** eBPF
(`./isolated-vm/demo.sh --all`); the genuine-rootkit data point is **pending** the gated,
operator-run step. Record: `../results/live-rootkit-testbed.md`.
