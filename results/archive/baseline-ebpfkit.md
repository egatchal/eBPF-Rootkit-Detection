# Baseline, ebpfkit vs. ebpfkit-monitor

**Date:** 2026-11-21
**Rootkit:** ebpfkit (<https://github.com/Gui774ume/ebpfkit>), author's own shipped bytecode.
**Detector:** ebpfkit-monitor, static-analysis mode (see `../../detectors/`).
**Goal of this run:** confirm the detector flags the unmodified rootkit, the "before"
picture every evasion variant is measured against.

## How the sample was obtained (no rootkit was run)

ebpfkit commits its *compiled* eBPF objects, gzip-embedded in `pkg/assets/probe.go`
(go-bindata of `bootstrap.o` + `main.o`). We extracted them by decompressing that data in
an isolated throwaway Go module, none of the rootkit's own code was compiled or executed.
Full steps in `../../rootkits/README.md`. Result: two genuine eBPF ELF objects,
`main.o` (2.3 MB) and `bootstrap.o` (628 KB).

## Result: CAUGHT

The detector parsed both objects and inventoried their helper usage. `main.o` contains
**27 distinct helpers across ~50 programs**, including the ones a helper-based detector
treats as suspicious:

| Flagged helper | # programs in `main.o` that use it | Meaning |
|----------------|-----------------------------------:|---------|
| `BpfProbeWriteUser` (`bpf_probe_write_user`) | **11** | writes userspace memory, falsify data other processes read |
| `BpfOverrideReturn` (`bpf_override_return`)  | **3**  | fake kprobed syscall return values |
| `BpfProbeReadUser` (`bpf_probe_read_user`)   | 0      | *not used*, ebpfkit reads via the generic `bpf_probe_read` instead |
| `BpfProbeReadUserStr`                         | 0      | not used |
| `BpfSendSignal` / `BpfSendSignalThread`       | 0      | not used |
| `BpfGetCurrentPidTgid`                        | 31     | ubiquitous; benign on its own (target selection) |
| `BpfGetCurrentComm`                           | 2      | process-name lookup |

The program section names are self-documenting and map directly to rootkit behaviors we
can target for evasion:

- **File-content falsification:** `kprobe/fa_override_content_user`,
  `kprobe/fa_fill_with_zero_user` (both use `BpfProbeWriteUser`).
- **Directory/process hiding:** `kprobe/fa_override_getdents_user` (`BpfProbeWriteUser`,
  775×) and `kretprobe/__x64_sys_getdents64` (`BpfOverrideReturn`).
- **Hiding from `read`:** `kretprobe/__x64_sys_read` (`BpfProbeWriteUser` + `BpfOverrideReturn`).
- **Self-defense / hiding from bpf tooling:** `kretprobe/__x64_sys_bpf` (`BpfProbeWriteUser`
  + `BpfOverrideReturn`), `kprobe/bpf_map_new_fd`.
- **Credential theft:** `uprobe/md5_crypt_verify`, `uprobe/plain_crypt_verify`.

Full detector output is saved in:

- `baseline-ebpfkit-main.report.txt`
- `baseline-ebpfkit-bootstrap.report.txt`

## What this gives the project

1. A confirmed **positive baseline**: the detector flags ebpfkit via `BpfProbeWriteUser`
   and `BpfOverrideReturn`. Any evasion variant "succeeds" when the helper the detector
   would query for a behavior no longer appears, yet the effect is preserved.
2. A concrete **behavior → flagged-helper → program-section** map (above) to pick the
   first behaviors to rewrite (strong candidates: file-content falsification via
   `fa_override_content_user`, and directory hiding via `fa_override_getdents_user`).

## Reproduce

```sh
# from repo root, after detector image is built (see ../detectors/ENVIRONMENT.md)
# and objects extracted (see ../rootkits/README.md):
docker run --rm -v "$PWD/rootkits/ebpfkit/extracted:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/main.o --helper BpfProbeWriteUser
docker run --rm -v "$PWD/rootkits/ebpfkit/extracted:/samples:ro" \
  ebpfkit-monitor report --asset /samples/main.o
```
