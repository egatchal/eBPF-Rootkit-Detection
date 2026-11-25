# Benign case list

Each benign case is a **legitimate** eBPF program that uses a flagged helper for its
documented purpose. If a helper-based detector flags it, that is a **false positive** —
evidence the detector keys on the helper, not on intent. Each case mirrors a malicious
behavior that leans on the *same* helper, so the detector's blindness is shown from the
benign side.

Legend: ✅ built & flagged (false positive confirmed) · ◻ planned.

| # | Case (dir) | Flagged helper | Legitimate use | Mirrors (malicious) | Status |
|---|-----------|----------------|----------------|---------------------|--------|
| 1 | `error-injection/` | `bpf_override_return` (58) | Force a syscall to fail, on an opt-in basis, to test error handling (what `bpftrace override()` / BCC `inject.py` do). | ebpfkit self-defense: forging syscall returns (`kretprobe/__x64_sys_bpf`). | ✅ flagged |
| 2 | `write-user-test/` | `bpf_probe_write_user` (36) | Write a fault sentinel into the test process's **own** read buffer to exercise parse-error paths (userspace fault injection). | ebpfkit file-read falsification (`fa_override_content_user`) — see variant Pair A. | ✅ flagged |
| 3 | `read-user-trace/` | `bpf_probe_read_user` / `_str` (112/114) | A tracer reads a syscall's user-string argument (e.g. the path in `openat`) to **log** it — standard observability. | Reading another process's memory to exfiltrate secrets. | ✅ flagged |
| 4 | `self-watchdog/` | `bpf_send_signal` / `_thread` (109/117) | A supervisor sends `SIGKILL`/`SIGTERM` to **its own** runaway worker on a policy trip. | Killing/disabling a security agent. | ✅ flagged |
| 5 | `proc-metrics/` | `bpf_get_current_comm` + `bpf_get_current_pid_tgid` (16/14) | Per-process metrics/accounting: identify the current task to attribute counters. | Target selection for hiding / falsification. | ✅ flagged |

## Per-detector results (run 2026-11-22, Docker + WSL2 `6.6.87.2`)

Same five benign objects, three detectors. ✅ = flagged (false positive) · ⊘ = could not
inspect (load-dependent blind spot) · — = not flagged.

| Case | Flagged helper | `ebpfkit-monitor` (static ELF) | `bpftool` (static after load) | `Tracee` (behavioral) |
|------|----------------|:--:|:--:|:--:|
| `error-injection` | `bpf_override_return` | ✅ | ⊘ load fails (no `CONFIG_BPF_KPROBE_OVERRIDE`) | — |
| `write-user-test` | `bpf_probe_write_user` | ✅ | ✅ helper visible in xlated | — (raw `security_bpf` fires; no signature) |
| `read-user-trace` | `bpf_probe_read_user[_str]` | ✅ | ✅ helper visible | — |
| `self-watchdog` | `bpf_send_signal` | ✅ | ⊘ load fails (section-type guess for `perf_event/…`) | — |
| `proc-metrics` | `bpf_get_current_comm` | ✅ | ✅ helper visible | — |

**Reading the matrix.**
- **Two static helper-based tools agree** on the cases bpftool can load — they key on the
  same `call` instruction, confirming the false positive isn't an artifact of one tool.
- **bpftool is strictly weaker** than on-disk ELF parsing: it only sees a program *after*
  it loads, so anything that fails to load on the analyst's kernel (here: override-return
  and the perf_event section) is invisible to it, while `ebpfkit-monitor` flagged both
  from the `.o`.
- **Tracee (behavioral) does not flag any benign case.** Its raw `security_bpf` event
  fires on every bpf load (benign included), but no named signature trips — so the
  behavioral column is a clean *not-flagged*, which is exactly the boundary our evasion
  thesis says it does not cross. Per-detector detail (recorded WSL2-era results; the demos now live in the VM modes): `isolated-vm/README.md` ("Historical result").

## Notes

- Cases 1 and 2 are the twins of our two rootkit behaviors (Pair C and Pair A). They are
  the priority — they match the helpers the ebpfkit baseline was caught by
  (`BpfOverrideReturn`, `BpfProbeWriteUser`).
- Case 5's helpers are innocuous on their own and appear in *every* program (including the
  benign ones above). Flagging on them alone would be absurdly noisy — a useful point
  about combining helpers vs. single-helper queries.
- All cases are static-analysis inputs (plain `.o`). Testing them against a **runtime /
  behavioral** detector (e.g. Datadog detection primitives) requires actually loading them
  on a kernel (WSL2) — track those outcomes separately per detector.
- Per-case detail and detector output live in each case's `result.md`.
