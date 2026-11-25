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

## Update 2026-11-25 — widening `static-helper-scan` to the full threat-model set

`static-helper-scan` originally watched only `bpf_probe_write_user` (36) + `bpf_override_return`
(58). We widened it to the ControlPlane / Linux Foundation *eBPF Security Threat Model* in-program
set by adding `bpf_send_signal` (109) and `bpf_probe_read_user` (112). Measured effect on the full
matrix (`./isolated-vm/run-detectors.sh --detector static-scan`):

| | Before (36, 58) | After (36, 58, 109, 112) |
|---|:--:|:--:|
| **Malicious caught** (`bad-bpf`, of 7) | 5/7 | **6/7** |
| **Benign false positives** (of 5) | 2/5 | **4/5** |

- **Gain:** `bad-bpf/bpfdos` flips `missed → caught` (its DoS uses `bpf_send_signal`).
- **Cost:** two new false positives — `read-user-trace` (`bpf_probe_read_user`) and `self-watchdog`
  (`bpf_send_signal`), both legitimate uses of the newly-watched helpers. **+1 true positive bought
  +2 false positives.** `proc-metrics` stays correctly un-flagged (uses neither), a control showing
  the scanner isn't flagging everything.
- **Does not help the structural blind spot:** `bad-bpf/writeblocker` and `variants/…/read_fmod_ret`
  are **still missed** — they reach their effect through the `fmod_ret` program type, with *no*
  helper on any watchlist. Widening the helper set cannot close a non-helper evasion.

**Takeaway:** widening the watchlist to the authoritative threat-model set is a real,
source-backed improvement, but it trades a steeply worse false-positive rate for one extra
detection, and it still cannot touch the program-type (`fmod_ret`) evasion. The lever that would
catch that is a program-type/attach-type check, not a longer helper list.
