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

## Safety checks
- **Self-check:** for every executable section the scanner independently counts `0x85`
  opcodes from a raw `llvm-objdump -s` hexdump and requires it to equal the number of call
  insns the text parser saw; mismatch => exit 2 (guards against objdump format drift /
  under-reporting). `tests/hexoff.bpf.o` (>20 insns, calls late) is a regression case; a mutant
  parser that drops late instructions was confirmed to trip the self-check.
- imm/src are read from the raw instruction bytes, not the printed `call N` text (LLVM 19
  prints `call 0x24`, LLVM 14 prints `call 36`); verified on both. Address column is accepted
  as hex or decimal. Helper table accepts old (`FN(name)`) and new (`FN(name, id, ..)`) headers.
- Exit codes: 0 clean, 1 flagged helper present, 2 tool/parse failure (not an ELF, zero
  programs, missing table, self-check mismatch). Run `tests/run.sh` to diff against golden output.
- kfunc/extern vs cross-section static call: both appear as `src=1, imm=-1` + reloc on LLVM<=15;
  we call it a kfunc only if the reloc symbol is undefined in the symbol table.

## Validation (2026-11-24)
- `fixtures/demo.bpf.o`: probe_read_user(112), probe_write_user(36) -- same set as ebpfkit-monitor.
- `benign/write-user-test/.../self_write_test.bpf.o`: get_current_comm(16), probe_write_user(36) -- same.
- `tests/hexoff.bpf.o` (60 insns): get_current_pid_tgid(14), probe_write_user(36),
  override_return(58) -- same three as ebpfkit-monitor, calls at insns 1/54/57.
- `variants/kfunc-blindspot/kfunc_probe.bpf.o` (built from committed source): the scanner
  **enumerates** the kfuncs (bpf_rcu_read_lock/unlock) and does not crash on `.ksyms`, unlike
  ebpfkit-monitor (`.ksyms: missing size`, no report). So the parser-poison denial-of-analysis
  evasion does not work against this parser. It does **not** classify kfuncs as dangerous: a
  kfunc-based write primitive would still be unflagged.

## Limits
Only sees helpers named by a direct `call`. Output text depends on objdump (LLVM 14 and 19 tested).
