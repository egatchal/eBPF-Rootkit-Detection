# Result — benign proc-metrics

**Date:** 2026-11-21
**Program:** `src/proc_metrics.bpf.c` → `src/proc_metrics.bpf.o`
**Detector:** `ebpfkit-monitor` static mode.
**Status:** **FLAGGED (false positive)** when the analyst queries these helpers — but see note.

## What we showed

A trivial, read-only per-process metrics collector is inventoried as using
`bpf_get_current_pid_tgid` and `bpf_get_current_comm`. These helpers are harmless on their
own and appear in almost every eBPF program, so a detector that queries them as
"suspicious" flags essentially everything — the clearest false-positive case. The useful
signal is only in *combining* them with a genuinely dangerous helper, not in either alone.

## Helper inventory (`report`)

```
eBPF helpers report (detected 1 different helpers):
  - BpfGetCurrentPidTgid:
    * tracepoint/sched/sched_process_exec: 1
  - BpfGetCurrentComm:
    * tracepoint/sched/sched_process_exec: 1
```

## Reproduce

```sh
cd benign/watched-helpers/control/proc-metrics/src
docker run --rm -v "$PWD:/w" -w /w alpine:3.20 \
  sh -c "apk add --no-cache clang llvm && clang -O2 -g -target bpf -c proc_metrics.bpf.c -o proc_metrics.bpf.o"
docker run --rm -v "$PWD:/samples:ro" ebpfkit-monitor prog \
  --asset /samples/proc_metrics.bpf.o --helper BpfGetCurrentComm
```
