# static-helper-scan — independent static helper scanner (candidate #4)

Lists, per eBPF program in a compiled `.o`, every helper it calls (id + name), flagging the
**ControlPlane / Linux Foundation eBPF Security Threat Model** in-program helper set:
`bpf_probe_write_user` (36), `bpf_override_return` (58), `bpf_send_signal` (109), and
`bpf_probe_read_user` (112). (`bpf_map_get_fd_by_id` from that list is a `bpf()` syscall
command, not an in-program helper, so it cannot appear as a call instruction.) **Pure static**:
no kernel, no root, no VM.

## How it decides
`llvm-objdump -dr` (LLVM's BPF disassembler) -> awk. A BPF call is opcode `0x85`; the
`src_reg` nibble tells helper (0) / bpf-to-bpf (1) / kfunc (2). For helpers the immediate is the
helper id, mapped to a name via a table generated at image build from the kernel uapi
`linux/bpf.h` (`__BPF_FUNC_MAPPER`, `gen-helpers.sh`). LLVM <=15 emits kfunc/extern calls as
`src=1, imm=-1` plus an `R_BPF_64_32` reloc; those are reported as `kfunc/extern call: <symbol>`.
No blocklist beyond the flagged ids (defined once in `scan.sh`); the verdict is "is a flagged
helper present". Widening this set is a deliberate detection tradeoff — see the measured
false-positive cost in `../../results/false-positives.md`.

## D3 hardening toggles (opt-in; default off = D2)

Four Stage-3 rules reach evasions the helper-id watchlist cannot. They are **opt-in env flags**,
so the default verdict is unchanged (D2); `demo.sh` forwards them into the container. Measured
TP-gain vs FP-cost per lever: `../../results/d3-hardening.md`.

| Env | Rule | Catches |
|-----|------|---------|
| `D3_PROGTYPE=1` | flag the `fmod_ret` return-override program type (no helper) | `deny_fmod_ret`, `read_fmod_ret` |
| `D3_KFUNC=1` | flag dangerous kfuncs by name (`bpf_dynptr_write`, `bpf_dynptr_from_mem`, `bpf_task_from_pid`) | `write_dynptr_falsify`, `kfunc_acquire_read` |
| `D3_OUTPUT=1` | flag output channels (perf `#25`, seq `#126/#127`, ringbuf `#130/#131/#132`) | `read_stack_btf_seq`, `iter_seq` |
| `D3_KREAD=1` | flag kernel reads `#113/#115` at **any** attach, not just return probes | `cred_walk`, `dentry_walk` |

`D3=1` enables all four. Example: `D3_OUTPUT=1 detectors/static-helper-scan/demo.sh <obj>`.
Each flagged item is tagged in the output (e.g. `[prog-type]`, `[output-channel]`, `[kfunc-cap]`,
`[any-attach-kread]`). These rules have a real false-positive cost — see the benign probes in
`../../benign/D3-PROBES.md`.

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
- `benign/watched-helpers/write-user/write-user-test/.../self_write_test.bpf.o`: get_current_comm(16), probe_write_user(36) -- same.
- `tests/hexoff.bpf.o` (60 insns): get_current_pid_tgid(14), probe_write_user(36),
  override_return(58) -- same three as ebpfkit-monitor, calls at insns 1/54/57.
- `variants/_demos/kfunc_probe.bpf.o` (built from committed source): the scanner
  **enumerates** the kfuncs (bpf_rcu_read_lock/unlock) and does not crash on `.ksyms`. It does
  **not** classify kfuncs as dangerous unless `D3_KFUNC=1`: a kfunc-based write primitive is
  otherwise unflagged.

  > **Note (2026-12-08):** the old claim that `ebpfkit-monitor` fails on kfunc objects
  > (`.ksyms: missing size`, no report) is **stale**. This repo's `ebpfkit-monitor` has a
  > `parseAssetFallback` instruction-only decoder (and, as of 2026-12-08, also falls back on
  > zero-program eager loads), so it *does* analyse kfunc and `fmod_ret` objects — it just drops
  > kfunc **calls** from the report (no helper id). `static-scan` remains the only parser that
  > lists kfuncs **by symbol**, which is why `D3_KFUNC` is the cross-parser source for the
  > tiered ebpfkit axis's kfunc rule. See `detectors/ebpfkit-tiers/README.md`.

## Limits
Only sees helpers named by a direct `call`. Output text depends on objdump (LLVM 14 and 19 tested).
