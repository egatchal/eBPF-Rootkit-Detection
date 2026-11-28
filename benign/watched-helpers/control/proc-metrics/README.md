# benign: proc-metrics  (case 5)

A **legitimate** per-process metrics collector that uses `bpf_get_current_pid_tgid` and
`bpf_get_current_comm` to attribute a counter to the running task. Reads only the current
task's own id/name, writes nothing, hides nothing.

These helpers are **ubiquitous and benign on their own** — they appear in nearly every
eBPF program (including the other benign cases here). This case exists to make that point:
a single-helper query that treats them as suspicious is almost entirely false positives.

- `src/proc_metrics.bpf.c` — the program (classic-eBPF style, no vmlinux.h).
- `result.md` — detector outcome.

## Helpers

| Helper | Why legitimate / innocuous |
|--------|----------------------------|
| `bpf_get_current_pid_tgid` (`BpfGetCurrentPidTgid`, 14) | Identify the current process to attribute a metric. |
| `bpf_get_current_comm` (`BpfGetCurrentComm`, 16) | Record the process name for the same record. |

```sh
docker run --rm -v "$PWD/benign/watched-helpers/control/proc-metrics/src:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/proc_metrics.bpf.o --helper BpfGetCurrentComm
```
