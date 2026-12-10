# Reproducing the results

This guide is for a newcomer who just cloned the repo and wants to regenerate the
figures and tables in the paper, or pick up the work. It runs the same on Linux, macOS,
and Windows, because every step runs inside Docker. For the research framing and the full
file map, see [`README.md`](README.md).

## What this project measures

We ask how much of a set of malicious eBPF techniques current **helper-based** detectors
actually catch, and where they go blind. The measurement is a grid: detectors (columns)
against attacks (rows), each cell a `caught` or `missed` verdict. The canonical set is
**62 execution-verified attacks** (each proven to perform its effect inside a disposable
VM) and **85 benign programs** used to measure false positives.

The detectors are one helper-ID signal read at three points on a program's load path:

- **ebpfkit-monitor** reads the on-disk ELF before load. We run it at four widening
  watchlists, **base -> V1 -> V2 -> V3**.
- **load-time** inspects helper IDs at `BPF_PROG_LOAD`.
- **bpftool** inspects the post-load translated dump.

The load-time and bpftool checks enumerate **every program in the object**, so a watched
call in a sibling program is seen. On the loadable set all three read the same helper
facts, which is why load-time and bpftool equal the ebpfkit `base` watchlist.

## Requirements

Everything runs in Docker, so you install no Python, no clang, and no detector toolchain
on the host.

| Requirement | Notes |
|-------------|-------|
| **Docker** | Docker Engine on Linux, or Docker Desktop on macOS / Windows. Any recent version. The daemon must be running. |
| **git** | to clone the repo. |
| **A POSIX shell (bash)** | Linux and macOS have it. On **Windows** use **Git Bash** or **WSL2**. The scripts set `MSYS_NO_PATHCONV=1` internally so Git Bash does not mangle container paths. |
| **make** (optional) | `make <target>` is a thin wrapper for `./reproduce.sh <target>`. Without it, call `./reproduce.sh` directly. |
| **Disk space** | the Docker images pull a few hundred MB. The **VM base image** used by the in-kernel detectors is several GB and is built on first use, so budget space for it only if you run the VM path. |
| **KVM** (VM path only) | the in-kernel detectors and `measure --vm` boot a Linux guest and need `/dev/kvm`. See the platform table below. |

### What each platform can regenerate

The **static / Docker targets** (`figures`, `attack-labels`, `demo`, `scan`,
`ebpfkit-baseline`, `rootkit-baselines`) run on any OS with Docker. The **in-kernel VM
detectors** (`bpftool`, `load-time`, `tracee`) and `measure --vm` boot a Linux guest under
QEMU and need `/dev/kvm` passed into the container, with no software fallback.

| Platform | Static / Docker targets | VM detectors + `measure --vm` |
|----------|:-----------------------:|:-----------------------------:|
| **Linux** with KVM enabled | yes | yes (the reliable path) |
| **Windows**, Docker Desktop + WSL2 | yes | works only when WSL2 exposes `/dev/kvm` to the container (it did on our setup, but this is not guaranteed on every machine) |
| **macOS**, Docker Desktop | yes | no. Docker Desktop's Linux VM does not expose `/dev/kvm`. |

This is not a blocker for reproducing the paper. The measurement outputs (the per-sample
TSVs) are **committed in `results/`**, so every figure and every table regenerates on all
three platforms without the VM. You need the VM only to re-measure the in-kernel axis from
scratch.

### Enabling KVM

You need this **only** for the in-kernel detectors (`measure --vm`, `all --vm`, and
`detector loadtime|bpftool|tracee`). The one check that works on every platform:

```sh
docker run --rm --device /dev/kvm alpine ls -l /dev/kvm
```

If it prints a `/dev/kvm` device line, you are ready. If it errors, set it up for your
platform:

- **Linux** — KVM ships in the kernel; you mainly need CPU virtualization on and permission
  to use the device.
  1. Enable virtualization (Intel VT-x / AMD-V) in the BIOS/UEFI if it is off.
  2. Confirm support: `sudo apt-get install cpu-checker && kvm-ok` should report *KVM
     acceleration can be used*, and `ls /dev/kvm` should exist.
  3. Grant your user access: `sudo usermod -aG kvm $USER`, then log out and back in.
  4. Re-run the Docker check above (Docker Engine passes `--device /dev/kvm` straight through).
- **Windows** — use **Docker Desktop with the WSL2 backend** (Settings → General → *Use the
  WSL 2 based engine*). WSL2 provides nested virtualization, so `/dev/kvm` appears inside the
  Docker VM on most recent Windows 11 builds. Run the repo's commands from a Git Bash or WSL2
  shell and re-run the Docker check. If `/dev/kvm` is absent, `wsl --update` and retry; some
  hosts still will not expose it, in which case use a Linux machine for the VM path.
- **macOS** — not supported. Docker Desktop's Linux VM does not expose `/dev/kvm` and there is
  no software fallback. Run the static targets on the Mac and the `--vm` targets on a Linux
  host (a cloud Linux VM with nested virtualization enabled works too).

## Quick start

From a clone, with Docker running:

```sh
# Linux / macOS (bash):
./reproduce.sh all          # rebuild the paper's table + figures from committed measurements
./reproduce.sh help         # list every target

# Windows (Git Bash or a WSL2 shell) -- identical command:
./reproduce.sh all
```

`all` is fast and needs only Docker. It does not touch the VM. To re-run the full pipeline
from scratch, including the VM measurement, use `all --vm` on a host with KVM (see below).

## One command, pick the result you want

`./reproduce.sh` is the single front door. Each target is independent, so you can
regenerate exactly one result. The targets fall into three groups: **derived** targets are
fast and rebuild from the measurement TSVs already in `results/`, **measurement** targets
re-derive those TSVs from scratch, and **baseline** targets scan the real rootkits.

| Target | Produces | Needs |
|--------|----------|-------|
| `./reproduce.sh figures` | all figures in `figures/out/` | Docker |
| `./reproduce.sh fig1` ... `fig7` | one figure | Docker |
| `./reproduce.sh attack-labels` | `results/attack-labels.csv` (+ validation totals) | Docker |
| `./reproduce.sh demo` | benign false-positive table (static) | Docker |
| `./reproduce.sh scan <path.o>` | one object scanned at base->V1->V2->V3 | Docker |
| `./reproduce.sh measure` | re-measure the static watchlist axis -> `results/ebpfkit-tiers-persample.tsv` | Docker |
| `./reproduce.sh measure --vm` | also re-measure the in-kernel axis -> `results/runtime-corpus.tsv` | Docker + KVM, slow |
| `./reproduce.sh detector <name> <program>` | one detector x one program verdict | Docker (+ KVM for VM detectors) |
| `./reproduce.sh benign-matrix [--vm]` | the benign matrix | Docker (+ KVM with `--vm`) |
| `./reproduce.sh ebpfkit-baseline` | scan the real ebpfkit object from `mal/ebpfkit/` | Docker + the object (see below) |
| `./reproduce.sh rootkit-baselines` | build + scan the other real rootkits | Docker + network |
| `./reproduce.sh all` | attack-labels + figures + demo (from committed TSVs) | Docker |
| `./reproduce.sh all --vm` | the whole pipeline: measure + baselines, then table + figures | Docker + KVM, slow |

`make figures`, `make fig2`, `make attack-labels`, `make measure`, and so on work the same
way where `make` is available. On Windows without `make`, call `./reproduce.sh` directly.

### The full pipeline, in order

The results are produced in three layers. You rarely need all of it, because the
measurement outputs are committed, but this is the end-to-end order from a fresh clone:

```sh
# Fast path -- rebuild the paper's table and figures from the committed measurements:
./reproduce.sh all                 # == attack-labels + figures + demo

# Full path -- re-measure everything first, then rebuild (slow; needs KVM + network):
./reproduce.sh all --vm
#   1. measure --vm      corpus -> results/ebpfkit-tiers-persample.tsv + runtime-corpus.tsv
#   2. ebpfkit-baseline  real ebpfkit object (mal/ebpfkit/) -> scanned
#   3. rootkit-baselines other rootkits -> built + scanned
#   4. attack-labels     the two TSVs -> results/attack-labels.csv (validated)
#   5. figures           figures/data/*.csv -> figures/out/*
```

Step 4 reads the TSVs from steps 1-3, and step 5 reads the figure data, so the order is a
real dependency chain. The fast path skips steps 1-3 and trusts the committed TSVs.

### The figures

`figures/make_figures.py` has one function per figure and reads only `figures/data/*.csv`.

| Figure | Shows |
|--------|-------|
| `fig1` | Per capability, attacks detected by the widest watchlist (V3) vs. that evade |
| `fig2` | Coverage per detector: ebpfkit base->V1->V2->V3, plus load-time and bpftool |
| `fig3` | Evasion coverage vs. benign false-positive cost as the watchlist widens |
| `fig4` | The attacks no watchlist width catches, against the shrinkable substitution pool |
| `fig5` | Evasion-type breakdown (substitution / fragmentation / semantic-gap / mixed) |
| `fig6` | Evasion class by detector (small multiples) |
| `fig7` | Capability by detector (small multiples) |

To change a figure's numbers, edit the CSV in `figures/data/` (each file's header names
its source) and re-render. Do not hand-edit the files in `figures/out/`.

### The per-attack table

`results/attack-labels.csv` is the canonical per-attack table: for each of the 62 attacks
it gives the capability, the evasion class, and the verdict under every detector
(`base,v1,v2,v3,loadtime,bpftool`). `./reproduce.sh attack-labels` rebuilds it from the
measured per-sample files (`results/ebpfkit-tiers-persample.tsv` and
`results/runtime-corpus.tsv`) and prints validation totals that must match the paper.

## How the underlying measurement works

The figures and the table are built from measurements already recorded in `results/`. You
do not need to re-run anything to reproduce them. The measurement targets exist for when
you want to re-derive those TSVs from scratch.

- **Re-measure the whole static axis**: `./reproduce.sh measure` runs the four-watchlist
  scan over every object under `variants/` and rewrites
  `results/ebpfkit-tiers-persample.tsv` (wraps `detectors/ebpfkit-tiers/scan-corpus.sh`).
  It re-derives the `base/v1/v2/v3` columns. The `loadable` column is the kernel-6.8
  verifier result (a VM fact) and is carried over unchanged, as are the benign and `mal`
  rows, which come from the benign-matrix and baseline targets below.
- **Re-measure the in-kernel axis**: `./reproduce.sh measure --vm` additionally boots a
  disposable Ubuntu 24.04 / kernel 6.8 guest under QEMU/KVM for each sample and rewrites
  `results/runtime-corpus.tsv` (the load-time and bpftool verdicts). This step needs KVM,
  so it runs on a Linux host (see the platform table). The KVM setup is in
  [`isolated-vm/README.md`](isolated-vm/README.md).
- **Scan one object** at four widths: `./reproduce.sh scan <path.o>`. **One detector
  against one program**: `./reproduce.sh detector <name> <program>`.
- **Benign false positives**: `./reproduce.sh demo` (static) or
  `./reproduce.sh benign-matrix --vm`.

### The real-rootkit baselines

`./reproduce.sh ebpfkit-baseline` reproduces the anchor result: the detector catches the
rootkit it was built for. ebpfkit ships its compiled eBPF bytecode gzip-embedded in its Go
source (`pkg/assets/probe.go`), not as loose `.o` files, so you supply the object yourself.
Decode `main.o` out of `probe.go` with any go-bindata tool and drop it at `mal/ebpfkit/main.o`
(gitignored), then run the target. The steps are in
[`rootkits/README.md`](rootkits/README.md). ebpfkit itself is never built or run, only its
bytecode is scanned. If the object is absent, the target prints these instructions and
exits. The other rootkits (`bad-bpf`, TripleCross) build to objects and get scanned by
`./reproduce.sh rootkit-baselines`. Recorded baselines live in `results/baseline-rootkits.md`
and `results/archive/`.

## Where the canonical results live

- `results/attack-labels.csv` -- the per-attack verdict table (regenerated above).
- `results/deed-positive-corpus.md` -- how the 62-attack basis is defined and verified.
- `results/ebpfkit-tiers.md` + `results/ebpfkit-tiers-persample.tsv` -- the ebpfkit
  base/V1/V2/V3 watchlist measurement.
- `results/runtime-corpus.tsv` -- the in-kernel load-time and bpftool verdicts.
- `figures/out/` -- the rendered figures.

`results/README.md` indexes the rest. Several analysis notes there are older snapshots of
a growing attack set (you will see counts of 63, 79, and 82 in some files). For any
current claim, the 62-attack basis above is authoritative.

## Repository map, short version

```
detectors/     helper-ID detectors (ebpfkit-monitor reference tool, ebpfkit-tiers 4-width scan)
variants/      the evasion attacks, organized by goal (read / falsify / hide-deny / kill / network)
benign/        benign programs that use watched helpers (false-positive probes)
mal/           drop-in slot for operator-supplied rootkit objects (gitignored)
isolated-vm/   the disposable-KVM harness for the load-time / bpftool / tracee detectors
figures/       figure data, the render script, and generated output
results/       measurements and analysis notes (attack-labels.csv is canonical)
docs/          methodology, plans, and notes
```

To add a program (a row) or a detector (a column), see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Scope and safety

The attacks under `variants/` are static source (offsets elided) and are not built to
load on their own. Loading a real rootkit sample is a gated, operator-run step inside the
disposable VM, acting only on dummy targets the harness owns. Some of the evasion
techniques here are new. Treat the repository as offensive-capable research material and
keep it in the isolated environment it was built for.
