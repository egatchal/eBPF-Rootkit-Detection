# Results — false positives

**Question (from the project's guiding questions):** do benign programs that legitimately
use a *flagged* helper get falsely flagged — revealing whether a detector targets **intent**
or just the **helper** itself?

**Answer:** yes, for both static helper-based detectors. Every benign case is a documented,
legitimate use of a flagged helper, yet the static detectors flag all of them. The
behavioral detector (Tracee) does not. See `../benign/CASES.md` for per-case detail and each
`../benign/*/result.md` for raw detector output.

Runs: 2026-11-22, Docker + WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`. Regenerate with
`./run-detectors.sh` from the repo root.

## The suite

Five benign programs, each exercising one flagged helper for its intended purpose, each
mirroring a malicious behavior that leans on the *same* helper:

| # | Benign case | Flagged helper | Legitimate use | Mirrors (malicious) |
|---|-------------|----------------|----------------|---------------------|
| 1 | `error-injection` | `bpf_override_return` | opt-in syscall fault injection (`bpftrace override()`) | ebpfkit self-defense: forging `bpf()`/`getdents` returns |
| 2 | `write-user-test` | `bpf_probe_write_user` | write a fault sentinel into the test process's **own** buffer | ebpfkit file-read falsification (`fa_override_content_user`) |
| 3 | `read-user-trace` | `bpf_probe_read_user[_str]` | a tracer logs a syscall's user-string arg (e.g. `openat` path) | reading another process's memory to exfiltrate |
| 4 | `self-watchdog` | `bpf_send_signal` | a supervisor `SIGKILL`s **its own** runaway worker | killing/disabling a security agent |
| 5 | `proc-metrics` | `bpf_get_current_comm` + `_pid_tgid` | per-process metrics attribution | target selection for hiding/falsification |

## Results matrix

✅ = flagged (false positive) · ⊘ = could not inspect (load-dependent blind spot) · — = not flagged.

| Case | Flagged helper | `ebpfkit-monitor` (static ELF) | `bpftool` (static after load) | `Tracee` (behavioral) |
|------|----------------|:--:|:--:|:--:|
| `error-injection` | `bpf_override_return` | ✅ | ⊘ load fails (no `CONFIG_BPF_KPROBE_OVERRIDE`) | — |
| `write-user-test` | `bpf_probe_write_user` | ✅ | ✅ helper visible | — (raw `security_bpf` fires; no signature) |
| `read-user-trace` | `bpf_probe_read_user[_str]` | ✅ | ✅ helper visible | — |
| `self-watchdog` | `bpf_send_signal` | ✅ | ⊘ load fails (section-type guess) | — |
| `proc-metrics` | `bpf_get_current_comm` | ✅ | ✅ helper visible | — |

## What each column means

- **`ebpfkit-monitor` (static ELF parse):** flags **5/5**. It keys on the numeric helper ID
  in each `call` immediate and does no data-flow/intent analysis (see
  `../detectors/ebpfkit-monitor/DETECTION-NOTES.md`), so a legitimate caller is
  indistinguishable from a malicious one using the same helper. This is the core
  false-positive result.
- **`bpftool` (static after load):** flags the helper for the **3/5** cases that load on
  this kernel, agreeing with `ebpfkit-monitor` — the false positive is not an artifact of
  one tool. The other 2 cannot be inspected because bpftool only sees a program **after it
  loads**; anything that fails to load on the analyst's kernel is invisible to it, a blind
  spot the on-disk ELF scan does not have.
- **`Tracee` (behavioral):** flags **0/5**. Its raw `security_bpf` LSM event fires on every
  `bpf()` load (benign included), so at the event level it is no better at telling intent
  apart — but discrimination is the job of Tracee's named **signatures**, and none of the
  benign cases trip one. The honest behavioral verdict is *not flagged*.

## Baseline contrast

The unmodified **ebpfkit rootkit** is **CAUGHT** by `ebpfkit-monitor` via the same helpers
(`BpfProbeWriteUser`, `BpfOverrideReturn`) — see `baseline-ebpfkit.md`. So the static
detector gives the **same verdict** ("flagged") for the real rootkit and for a benign
program that happens to use the same helper. That equivalence is the point: single-helper
matching cannot separate malice from legitimate use.

## Takeaway for the thesis

- A static helper-based "flag" carries **no information about intent** — it is a statement
  about the program's helper set, nothing more.
- This cuts both ways and motivates the evasion work: if the detector's verdict is purely a
  function of which helper IDs appear, then (a) benign programs are false-positived, and
  (b) a malicious program that reaches the same effect **without** the queried helper ID
  will be missed. (b) is tested under `../variants/` (not yet built).
