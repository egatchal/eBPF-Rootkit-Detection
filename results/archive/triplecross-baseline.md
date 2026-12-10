# Baseline, TripleCross vs. the static helper detectors

**Date:** 2026-11-30
**Sample:** [`TripleCross`](https://github.com/h3xduck/TripleCross) (h3xduck), branch `master`
(fetched as a release tarball, 2026-11-30). A full public eBPF rootkit, syscall-hooking
backdoor + XDP/TC network C2 + library injection + execution hijack, modern libbpf/CO-RE.
Unlike `ebpfkit` (pre-CO-RE), its kernel object is a single modern CO-RE ELF.
**Detectors:** `static-scan` (independent llvm-objdump helper-set scanner,
`../../detectors/static-helper-scan/`) and `ebpfkit-monitor` (`../../detectors/ebpfkit-monitor/`).
Both pure-static, no execution.
**Goal:** add a second, *full* rootkit baseline beyond `ebpfkit`/`bad-bpf` and see which of its
behaviors a helper-based detector catches vs. misses, in particular whether the network-backdoor
half is reachable by a helper watchlist at all.

## How the object was obtained (nothing was run)

The TripleCross source was fetched into a scratch directory **outside the repo** and treated as
untrusted data. Only the single kernel-side eBPF source `src/ebpf/kit.bpf.c` was clang-compiled
to `kit.bpf.o` in a throwaway Docker container (`ubuntu:24.04` + `clang-18`/`libbpf-dev`), using
the project's own include layout (`-target bpf`, `-I ebpf/include`, bundled `headervmlinux.h`).
**The userspace controller, the injection libraries, and the launcher were not built, and no
rootkit code was executed, loaded, or triggered.** The live load/trigger is the gated operator
step (`../../isolated-vm/`), deferred, see the note at the bottom.

> **One build nuance, scoping-relevant.** clang-18 rejected the object for exceeding the 512-byte
> BPF stack until compiled with `-mllvm -bpf-stack-size=16384`. That flag changes only whether the
> kernel *verifier* would accept the program; it does **not** change the emitted `call`
> instructions, which is all the static helper scan reads. So the object is a faithful input for
> helper-ID analysis even though it is not in loadable form, and the fact that it does not load
> as-is on a modern kernel is itself consistent with the "load is a separate wall" theme.

## Result: the rootkit is flagged overall, but its network backdoor is not

`kit.bpf.o` contains **12 eBPF programs**. `static-scan` flags **6 / 12** at baseline (D2) and
**7 / 12** with all D3 hardening on. Because at least one program trips the watchlist, the rootkit
*as a whole* is caught by the static helper approach, but **which** programs evade is the point.

| Program (section) | Rootkit role | Watched helper used | D2 | D3 |
|---|---|---|:--:|:--:|
| `tp/syscalls/sys_exit_read` | falsify file-read content | `probe_read_user` (112), `probe_write_user` (36) | **caught** | caught |
| `tp/syscalls/sys_enter_openat` ×2 | hook file opens / read paths | `probe_read_user` (112) | **caught** | caught |
| `tp/syscalls/sys_exit_getdents64` | hide directory entries | `probe_read_user` (112), `probe_write_user` (36) | **caught** | caught |
| `tp/syscalls/sys_enter_timerfd_settime` | backdoor timer trigger | `probe_read_user` (112), `probe_write_user` (36) | **caught** | caught |
| `uprobe/execute_command` | command / library injection | `probe_write_user` (36), `probe_read_user` (112) | **caught** | caught |
| `xdp_prog` (`xdp_receive`) | **XDP network backdoor / C2 trigger** | **none** (xdp_adjust_tail 65, csum_diff 28, ringbuf 131/132) | **missed** | flagged¹ |
| `tp/sched/sched_process_exec` | exec-hijack targeting | none (pid_tgid only) | missed | missed |
| `tp/syscalls/sys_enter_read` | read-hook bookkeeping | none (pid_tgid, map ops) | missed | missed |
| `tp/syscalls/sys_enter_getdents64` | dirent-hide setup | none (`probe_read` 4, map ops) | missed | missed |
| `tp/syscalls/sys_enter_execve` | exec-hook filter | none (comm, pid_tgid) | missed | missed |
| `tp/syscalls/sys_exit_timerfd_settime` | timer bookkeeping | none (comm, map ops) | missed | missed |

¹ D3 flags `xdp_receive` **only** via the `D3_OUTPUT` ring-buffer rule (`bpf_ringbuf_reserve`
131 / `bpf_ringbuf_submit` 132), an output-*channel* heuristic, not a malice signal. Benign
telemetry uses the same ring buffer, so this is exactly the rule whose false-positive cost is
measured in `d3-hardening.md` / `../../benign/D3-PROBES.md`. The helper watchlist proper never
reaches the XDP program.

## Findings

1. **The syscall-hooking half is caught; the network-backdoor half is invisible.** Every
   file/dir-hiding, read-falsification, and injection behavior routes through
   `bpf_probe_write_user` / `bpf_probe_read_user` and is flagged at D2. But TripleCross's **XDP
   network backdoor** (`xdp_receive`, the magic-packet C2 trigger, arguably its stealthiest,
   most persistent component) calls **no watched helper at all**: it works on packet memory with
   `bpf_xdp_adjust_tail`, `bpf_csum_diff`, and a ring buffer. A helper-ID detector is structurally
   blind to the networking axis. This extends the `bad-bpf` result (there the off-axis misses were
   `fmod_ret` and `bpf_send_signal`) to a *third* off-helper-axis exit: **XDP/TC networking**.

2. **A rootkit splits cleanly into "effect" programs and "coordination" programs.** Half of
   TripleCross's programs (exec/read/getdents *enter* hooks, timer bookkeeping) only do targeting
   and map bookkeeping, pid/comm filtering, `bpf_probe_read` of kernel structs, and carry no
   watched helper. Individually each is benign to the scanner; the malice lives in the paired
   *exit*/uprobe program that touches user memory. This is the per-program-reasoning limit (root
   R3 in `evasion-taxonomy.md`) occurring naturally in a real rootkit, not a hand-built sample.

3. **`ebpfkit-monitor` cannot parse the object.** Both the `prog` and `report` subcommands abort:
   `load BTF maps: map backdoor_phantom_shell: unrecognized field pinning in BTF map definition`
   and `map rb_comm: missing 'key' in type`. Its `cilium/ebpf` asset parser predates modern
   libbpf BTF map features (pinning, keyless `BPF_MAP_TYPE_RINGBUF`). The rootkit-specific tool is
   **inapplicable to current CO-RE rootkits**, while the raw-byte `static-scan` reads the object
   fine, identical to the `bad-bpf` finding (`bad-bpf-baseline.md` §3).

## Where this plugs into the thesis

- **Baseline widening:** a second *full* rootkit (not demos) confirms the helper-ID approach
  catches the memory-tampering behaviors it was designed for, across a new behavior set
  (read falsify, dir hide, timer backdoor, uprobe injection).
- **Evasion catalogue:** the XDP network backdoor is a *naturally occurring* off-helper-axis
  evasion pulled from a real public rootkit, a new off-axis exit (networking) alongside
  `bad-bpf`'s `fmod_ret` and `send_signal`. It reinforces the on/off-axis spine: widening the
  helper watchlist cannot reach a program that calls no helper of interest.
- **Live detection (bpftool / tracee / loadtime) is the deferred gated operator step:** load
  `kit.bpf.o` inside the disposable VM (`../../isolated-vm/`) and feed the result back via
  `test.sh` / `test-suite.sh`. As-built the object needs an enlarged stack / modern kernel to
  load, and TripleCross's XDP C2 must never be triggered outside the isolated guest. Not done here.
