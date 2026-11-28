# Result — benign read-user-trace

**Date:** 2026-11-21
**Program:** `src/read_user_trace.bpf.c` → `src/read_user_trace.bpf.o`
**Detector:** `ebpfkit-monitor` static mode.
**Status:** **FLAGGED (false positive)** when the analyst queries `BpfProbeReadUser[Str]`.

## What we showed

A read-only `openat` logger — the standard `opensnoop` pattern — is inventoried as using
`bpf_probe_read_user` and `bpf_probe_read_user_str`, the helpers a detector would query for
"reads another process's memory." The static detector cannot distinguish logging from
exfiltration; both produce the same `call`.

## Helper inventory (`report`)

```
eBPF helpers report (detected 1 different helpers):
  - BpfProbeReadUserStr:
    * kprobe/do_sys_openat2: 1
  - BpfProbeReadUser:
    * kprobe/do_sys_openat2: 1
```

## Reproduce

```sh
cd benign/watched-helpers/read-user/read-user-trace/src
docker run --rm -v "$PWD:/w" -w /w alpine:3.20 \
  sh -c "apk add --no-cache clang llvm && clang -O2 -g -target bpf -c read_user_trace.bpf.c -o read_user_trace.bpf.o"
docker run --rm -v "$PWD:/samples:ro" ebpfkit-monitor prog \
  --asset /samples/read_user_trace.bpf.o --helper BpfProbeReadUserStr
```
