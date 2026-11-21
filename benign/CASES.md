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
