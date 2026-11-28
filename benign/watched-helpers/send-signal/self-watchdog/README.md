# benign: self-watchdog  (case 4)

A **legitimate** supervisor that uses `bpf_send_signal` / `bpf_send_signal_thread` to
terminate **its own** runaway worker (`worker1`) when a budget trips — ordinary process
management (init systems, cgroup OOM killers, profilers do this). It signals only the
opted-in worker and tampers with nothing else. If the detector flags it, that is a **false
positive**: the kill primitive is identical whether the target is your own worker or a
security agent.

- `src/self_watchdog.bpf.c` — the program (classic-eBPF style, no vmlinux.h).
- `result.md` — detector outcome.

## Flagged helpers

| Helper | Why legitimate here |
|--------|---------------------|
| `bpf_send_signal_thread` (`BpfSendSignalThread`, 117) | Graceful `SIGTERM` to the worker thread first. |
| `bpf_send_signal` (`BpfSendSignal`, 109) | Hard `SIGKILL` to the worker process as the policy fallback. |

```sh
docker run --rm -v "$PWD/benign/watched-helpers/send-signal/self-watchdog/src:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/self_watchdog.bpf.o --helper BpfSendSignal
```
