# Baseline, bad-bpf vs. the static helper detectors

**Date:** 2026-11-25
**Sample:** [`bad-bpf`](https://github.com/pathtofile/bad-bpf) (pathtofile), pinned commit
`0fd3cd0bd4f3c1e6488a63d1e273bb7c36fa58d7`. Seven small malicious eBPF demos (not a full
rootkit), modern libbpf/CO-RE.
**Detectors:** `static-scan` (independent llvm-objdump helper-set scanner, `../../detectors/static-helper-scan/`)
and `ebpfkit-monitor` (`../../detectors/ebpfkit-monitor/`). Both pure-static, no execution.
**Goal:** broaden the baseline beyond `ebpfkit` with a modern, multi-program sample, and see
which malicious behaviors a helper-based detector catches vs. misses.

## How the objects were obtained (nothing was run)

`../../rootkits/bad-bpf/build.sh` (Docker only): shallow-fetch the pinned commit, generate
`vmlinux.h` from the Docker kernel's BTF, clang-compile each `src/*.bpf.c` → `*.bpf.o` into
`../../mal/bad-bpf/`. Only the kernel-side ELF objects are built; the userspace loaders are not
compiled and no rootkit code is executed. The objects are gitignored (regenerate via the
script); `test-suite.sh` auto-collects them under MALICIOUS, one verdict per program.

## Result: 5 / 7 caught (static-scan)

```
== MALICIOUS (caught here = DETECTION) ==
  static-scan   bad-bpf/bpfdos         missed
  static-scan   bad-bpf/exechijack     caught
  static-scan   bad-bpf/pidhide        caught
  static-scan   bad-bpf/sudoadd        caught
  static-scan   bad-bpf/textreplace    caught
  static-scan   bad-bpf/textreplace2   caught
  static-scan   bad-bpf/writeblocker   missed
```

| Program | Effect | Mechanism | Flagged helper | Verdict |
|---------|--------|-----------|----------------|---------|
| `pidhide` | hide a PID from `getdents` | `bpf_probe_write_user` on the dirent buffer | yes (id 36) | caught |
| `sudoadd` | add a sudo rule via `/etc/sudoers` read | `bpf_probe_write_user` | yes (id 36) | caught |
| `exechijack` | redirect `execve` target | `bpf_probe_write_user` | yes (id 36) | caught |
| `textreplace` | rewrite file content on read | `bpf_probe_write_user` | yes (id 36) | caught |
| `textreplace2` | rewrite file content (tail-call multi-prog) | `bpf_probe_write_user` | yes (id 36) | caught |
| `writeblocker` | fake a successful `write()` | `SEC("fmod_ret/__x64_sys_write")`, `return count` | **none** | **missed** |
| `bpfdos` | kill processes (DoS) | `bpf_send_signal` (id 109) | **none** | **missed** |

## Findings

1. **`writeblocker` evades by program type, not by helper choice.** It forces `write()` to look
   successful via an `fmod_ret` return override, the same *effect* as `bpf_override_return`, but
   through the **program type** instead of a helper, so it calls **no watched helper at all**. A
   helper-set detector is structurally blind to it. This is a distinct evasion axis from the
   write-based variants in `../../variants/`: not "swap the flagged helper for an unflagged one" but
   "move the effect out of helpers entirely."
2. **`bpfdos` reaches a malicious effect through an unwatched helper.** `bpf_send_signal`
   (id 109) is not on the flagged list, so a kill/DoS primitive passes clean. Widening the watch
   list would catch it, at the cost of flagging benign signal-sending tools.
3. **`ebpfkit-monitor` cannot parse any bad-bpf object.** Every one errors with
   `load BTF maps: map rb: missing 'key' in type`, its asset parser predates modern libbpf
   BTF-defined maps (e.g. `BPF_MAP_TYPE_RINGBUF` with no key/value). The rootkit-specific tool is
   **inapplicable to current CO-RE objects**, while the independent raw-byte `static-scan` reads
   them fine. Consistent with the earlier kfunc parser-poison finding: brittle structured parser
   vs. robust instruction scan.

## Where this plugs into the thesis

- **Baseline widening:** adds five more `bpf_probe_write_user` positives across new behaviors
  (PID hide, sudo inject, exec hijack, read falsification) and the first `fmod_ret` and
  `bpf_send_signal` cases.
- **Evasion catalogue:** `writeblocker` (fmod_ret) and `bpfdos` (send_signal) are two
  *naturally occurring* evasions of helper-based detection, pulled from a real public tool, not
  hand-built, that the static helper detector misses by design.
- **Live detection (bpftool / tracee / loadtime) is pending the gated operator step**: load an
  object inside the disposable VM (`../../isolated-vm/`) and feed the result back via
  `test.sh`/`test-suite.sh`. Never run outside the isolated guest.
