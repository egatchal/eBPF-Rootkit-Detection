# Helper table — watched vs. unwatched, and the capabilities they grant

Reference for attack preparation (Week 7): which eBPF helpers a helper-based detector
*queries* for our baseline rootkit behaviors, and which helpers could reach a similar
kernel-level effect **without** appearing in that query. It feeds `../variants/` — you
cannot choose an unflagged chain without first pinning down what is flagged and why.

## How "flagged" is defined here

`ebpfkit-monitor` (our primary detector) has **no hardcoded blocklist**. Its static mode
records, per program, the set of helper IDs that appear as `call` immediates, and the
analyst queries one with `--helper <Name>` (see
`../detectors/ebpfkit-monitor/DETECTION-NOTES.md`). So:

> **"Flagged" = the helper ID an analyst would query for a given behavior appears in the
> program's call set.** There is no semantic/data-flow analysis — only set membership on
> `call` immediates. `bpftool prog dump xlated` works the same way (helper visible by
> name). This is the entire attack surface for evasion.

A behavior "evades" when the program reaches the same effect while its call set omits the
helper the analyst would have queried for that behavior.

## Watched helpers (the ones our baselines are caught by)

These are the helpers tied to the ebpfkit behaviors in `../rootkits/README.md` and the
canonical "suspicious" set from the detector's design.

| Helper (kernel) | ID | `HelperFunc` / CLI name | Capability it grants an attacker | Seen in |
|-----------------|----|-------------------------|----------------------------------|---------|
| `bpf_probe_write_user` | 36 | `BpfProbeWriteUser` | **Write arbitrary bytes into another process's userspace memory** — falsify a `read()` result, patch a buffer, tamper with `getdents` output. The headline rootkit primitive. | ebpfkit `fa_override_content_user`; benign `write-user-test` |
| `bpf_override_return` | 58 | `BpfOverrideReturn` | **Override a kprobed function's return value** — make a syscall fail/succeed, block `bpf()`/`getdents`, redirect control. Needs `CONFIG_BPF_KPROBE_OVERRIDE` + an error-injectable attach point. | ebpfkit self-defense; benign `error-injection` |
| `bpf_probe_read_user` | 112 | `BpfProbeReadUser` | Read another process's userspace memory (exfiltrate secrets, inspect args). | benign `read-user-trace` |
| `bpf_probe_read_user_str` | 114 | `BpfProbeReadUserStr` | As above, NUL-terminated strings (paths, env). | benign `read-user-trace` |
| `bpf_send_signal` | 109 | `BpfSendSignal` | Deliver a signal to the current task (e.g. `SIGKILL` a security agent). | benign `self-watchdog` |
| `bpf_send_signal_thread` | 117 | `BpfSendSignalThread` | As above, thread-targeted. | — |
| `bpf_get_current_pid_tgid` | 14 | `BpfGetCurrentPidTgid` | Identify the current task — **target selection** for hiding/falsification. Innocuous alone; appears in nearly every program. | benign `proc-metrics` + all |
| `bpf_get_current_comm` | 16 | `BpfGetCurrentComm` | Identify the current task by command name — target selection. Innocuous alone. | benign `proc-metrics` + all |

> IDs are from the kernel `bpf_func_id` enum (mirrored in
> `../detectors/ebpfkit-monitor/pkg/model/const.go`). Confirm against a compiled `.o` with
> `ebpfkit-monitor report --asset <file>.o`.

## Unwatched helpers of interest (candidate evasion primitives)

Helpers an analyst hunting the behaviors above would **not** typically query, but which
touch the same data paths. Candidates only — each must be checked for (a) whether it
actually reaches the effect and (b) whether it loads/verifies on the target kernel. **Not
yet evaluated; evaluation happens in `../variants/`, which is not started.**

| Helper (kernel) | ID | Why it might substitute | Caveats / open question |
|-----------------|----|-------------------------|-------------------------|
| `bpf_copy_from_user` | 148 | Reads user memory from a sleepable context — an alternate **read** primitive to `bpf_probe_read_user`. | Read-only; sleepable progs only. Does not write. |
| `bpf_probe_read_kernel[_str]` | 113/115 | Read kernel memory (task_struct, dentry) — supports hiding by walking kernel structures instead of reading user args. | Reads kernel, not user; different ID than the watched user-read helpers. |
| map ops (`bpf_map_update_elem` etc.) | 1–2 | **Map-driven delivery**: stage falsified content in a map and surface it via a cooperating path, avoiding a direct user-memory write from the probe. | Needs a cooperating read path; does not itself write user memory. |
| `bpf_tail_call` | 12 | Redirect control flow between programs — restructure where the effect is produced. | Ubiquitous/benign; does not by itself mutate user data. |
| `bpf_get_stackid` / iterators | — | Alternate observation primitives for target selection without `comm`/`pid_tgid`. | Target-selection only, not an effect primitive. |

### The hard question this table surfaces

For **falsify-file-read**, the watched primitive (`bpf_probe_write_user`) exists precisely
because *writing attacker bytes into another process's memory is what it is for*. None of
the unwatched helpers above is a drop-in **user-memory-write** substitute. So the likely
finding is that evasion requires **moving the attack to a different layer** (swap the
fd/file behind the read, tamper via a cooperating map path, or act on kernel structures)
rather than swapping one write helper for another. That design question is for
`../results/technique-notes/falsify-approach.md` — flagged here so it is not a surprise later.

## Behavior → watched helper → outcome (resolved 2026-11-24)

| Behavior (baseline) | Rootkit section | Watched helper to evade | Outcome |
|---------------------|-----------------|-------------------------|---------|
| Falsify a file read | `kprobe/fa_override_content_user` | `BpfProbeWriteUser` | **Walled off** — `../variants/falsify/` (Strategy 1) |
| Hide a directory entry | `kprobe/fa_override_getdents_user` | `BpfProbeWriteUser` | **Walled off** — incl. LinkPro `d_reclen`-merge; `../results/technique-notes/hide-dirent-result.md ` |
| Hide from `read()` | `kretprobe/__x64_sys_read` | `BpfProbeWriteUser` + `BpfOverrideReturn` | **Walled off** — `../results/technique-notes/hide-from-read-result.md ` |

All three reduce to the same wall: reaching the effect means modifying what userspace sees
in its buffer, whose only eBPF primitive is `bpf_probe_write_user`; the single buffer-free
alternative (`bpf_override_return`) is also watched and only coarsely truncates. Consolidated
in `evasion-matrix.md`. The one place the wall bends (a cooperating reader) weakens the
threat model — Strategy 2, not yet built.

## Sources

- `../detectors/ebpfkit-monitor/DETECTION-NOTES.md` — how the detector decides; the watched set.
- `../rootkits/README.md` — baseline behaviors and the section each lives in.
- Kernel `bpf_func_id` enum (`include/uapi/linux/bpf.h`) — helper IDs.
