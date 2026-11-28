# Result — benign self-watchdog

**Date:** 2026-11-21
**Program:** `src/self_watchdog.bpf.c` → `src/self_watchdog.bpf.o`
**Detector:** `ebpfkit-monitor` static mode.
**Status:** **FLAGGED (false positive).**

## What we showed

A supervisor that terminates its **own** runaway worker is inventoried as using
`bpf_send_signal` and `bpf_send_signal_thread` — the helpers a detector queries for
"kills/disables processes" (e.g. a rootkit disabling an EDR). The static detector cannot
tell self-management from sabotage; both emit the same `call`.

## Helper inventory (`report`)

```
eBPF helpers report (detected 1 different helpers):
  - BpfGetCurrentComm:
    * perf_event/watchdog_tick: 1
  - BpfSendSignalThread:
    * perf_event/watchdog_tick: 1
  - BpfSendSignal:
    * perf_event/watchdog_tick: 1
```

## Reproduce

```sh
cd benign/watched-helpers/send-signal/self-watchdog/src
docker run --rm -v "$PWD:/w" -w /w alpine:3.20 \
  sh -c "apk add --no-cache clang llvm && clang -O2 -g -target bpf -c self_watchdog.bpf.c -o self_watchdog.bpf.o"
docker run --rm -v "$PWD:/samples:ro" ebpfkit-monitor prog \
  --asset /samples/self_watchdog.bpf.o --helper BpfSendSignal
```
