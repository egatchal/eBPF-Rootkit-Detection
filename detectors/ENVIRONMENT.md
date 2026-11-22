# Running the ebpfkit-monitor detector

This sets up **ebpfkit-monitor's static-analysis mode**, which is the helper-based
detector for our project: given an eBPF ELF object (`.o`), it reports which helpers and
maps each program uses. See `ebpfkit-monitor/DETECTION-NOTES.md` for how it decides.

Static analysis needs **no kernel, no root, no BTF**, so it runs in a plain Linux
container. (The runtime `start` monitor is process-based, not helper-based, and needs a
privileged host kernel — not set up here.)

## Prerequisites

- **Docker** (Docker Desktop on Windows). Start Docker Desktop and confirm the daemon is
  up: `docker version` should print a **Server** section.

## Build the image

From the `detectors/` directory (the build context must contain `ebpfkit-monitor/`):

```sh
docker build -t ebpfkit-monitor .
```

## Run the detector on an ELF object

Mount the directory holding your `.o` files at `/samples`:

```sh
# From the repo root, assuming samples live in ./rootkits or ./variants
docker run --rm -v "$PWD/rootkits:/samples:ro" ebpfkit-monitor report --asset /samples/<file>.o

# Does a program use a flagged helper? (our caught/missed signal)
docker run --rm -v "$PWD/rootkits:/samples:ro" ebpfkit-monitor prog \
    --asset /samples/<file>.o --helper BpfProbeWriteUser
```

PowerShell uses `${PWD}` instead of `$PWD`:

```powershell
docker run --rm -v "${PWD}\rootkits:/samples:ro" ebpfkit-monitor report --asset /samples/<file>.o
```

Convenience wrappers are provided: `./analyze.sh <file.o> [args...]` (bash/WSL) and
`analyze.ps1 <file.o> [args...]` (PowerShell). Both build the image if needed and mount
the file's directory.

## Validated end-to-end run (known-positive fixture)

A tiny fixture that deliberately calls flagged helpers lives in `fixtures/`
(`demo.bpf.c` + the committed `demo.bpf.o`). This confirms the whole pipeline. Rebuild the
object with any `clang` that has the `bpf` target (note `-g`, which emits the **BTF** the
loader needs for data sections):

```sh
clang -O2 -g -target bpf -c fixtures/demo.bpf.c -o fixtures/demo.bpf.o
```

Run the detector on it:

```sh
docker run --rm -v "$PWD/fixtures:/samples:ro" ebpfkit-monitor report --asset /samples/demo.bpf.o
```

Expected output (abridged) — the helper inventory the evaluation reads as evidence:

```
eBPF helpers report (detected 1 different helpers):
  - BpfProbeReadUser:
    * kprobe/demo_flagged: 1
  - BpfProbeWriteUser:
    * kprobe/demo_flagged: 1
```

Caught vs. missed signal:

```sh
# CAUGHT: prints the program block
docker run --rm -v "$PWD/fixtures:/samples:ro" ebpfkit-monitor prog --asset /samples/demo.bpf.o --helper BpfProbeWriteUser
# MISSED: prints nothing (helper not used)
docker run --rm -v "$PWD/fixtures:/samples:ro" ebpfkit-monitor prog --asset /samples/demo.bpf.o --helper BpfOverrideReturn
```

> **Git Bash / MSYS note (Windows):** MSYS rewrites `/samples` and `/w` into Windows
> paths, breaking `-v` and `-w`. Prefix docker commands with `MSYS_NO_PATHCONV=1` and use
> `$(pwd -W)` for the host side, e.g.
> `MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W):/samples:ro" ebpfkit-monitor report --asset /samples/demo.bpf.o`.
> PowerShell and WSL are unaffected.

## Getting a sample `.o` to test against

The detector needs a compiled eBPF ELF object. Options, in order of ease:

1. Any eBPF `.o` already on disk (e.g. from libbpf examples, `bpftool`, or a build of one
   of our baseline rootkits in `../rootkits/`).
2. Build a baseline rootkit (`ebpfkit`, `TripleCross`) per its own instructions and point
   the detector at the resulting `.o`.

Until a real sample is in place, you can confirm the tool runs with `--help`:

```sh
docker run --rm ebpfkit-monitor --help
```

## Alternative: WSL2 native

WSL2 (Ubuntu 26.04, kernel 6.6, eBPF-capable) is also available on this machine but has
no Go toolchain installed. Installing Go there would let you build the binary natively and
additionally run the privileged `start` monitor against a live kernel. We default to
Docker because it mutates nothing on the host and is reproducible for the whole team. If
we later need the runtime monitor, document the WSL path here.
