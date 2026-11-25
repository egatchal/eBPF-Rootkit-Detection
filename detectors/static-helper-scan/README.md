# static-helper-scan — independent static helper scanner (candidate #4)

Lists, per eBPF program in a compiled `.o`, every helper it calls (id + name), flagging
`bpf_probe_write_user` (36) and `bpf_override_return` (58). **Pure static**: no kernel, no
root, no VM.

## How it decides
`llvm-objdump -dr` (LLVM's BPF disassembler) -> awk. A BPF call is opcode `0x85`; the
`src_reg` nibble tells helper (0) / bpf-to-bpf (1) / kfunc (2). For helpers the immediate is the
helper id, mapped to a name via a table generated at image build from the kernel uapi
`linux/bpf.h` (`__BPF_FUNC_MAPPER`, `gen-helpers.sh`). LLVM <=15 emits kfunc/extern calls as
`src=1, imm=-1` plus an `R_BPF_64_32` reloc; those are reported as `kfunc/extern call: <symbol>`.
No blocklist beyond the two flagged ids; the verdict is "is a flagged helper present".

## Run
```sh
detectors/static-helper-scan/demo.sh                 # default: detectors/fixtures/demo.bpf.o
detectors/static-helper-scan/demo.sh <path-to.o>     # builds the image on first use
```
Docker only; works from Git-Bash/WSL/Linux. Output per program: `helper #<id> <name>` lines,
`!! FLAGGED` when a flagged helper is present.

## Versus ebpfkit-monitor
| | ebpfkit-monitor | static-helper-scan |
|---|---|---|
| Parser | Go, `cilium/ebpf` ELF+BTF loader | `llvm-objdump` text + awk |
| Needs BTF parse to succeed | yes (whole object fails otherwise) | no (disassembly only) |
| kfunc objects | fatal: `.ksyms: missing size`, no report | parsed; kfuncs listed by symbol |
| Maps / program types | reported | not reported (helpers only) |

## Validation (2026-11-24)
- `fixtures/demo.bpf.o`: probe_read_user(112), probe_write_user(36) -- same set as ebpfkit-monitor.
- `benign/write-user-test/.../self_write_test.bpf.o`: get_current_comm(16), probe_write_user(36) -- same.
- `variants/kfunc-blindspot/kfunc_probe.bpf.o` (built from the committed source): scanner lists
  get_current_pid_tgid(14) + kfuncs bpf_rcu_read_lock/unlock; ebpfkit-monitor aborts. So the
  kfunc evasion does **not** generalize to an llvm-objdump-based parser.

## Limits
Only sees helpers named by a direct `call`; kfunc-based dangerous primitives are listed but not
classified. Output depends on objdump's text format (LLVM 14 tested, Debian 12).
