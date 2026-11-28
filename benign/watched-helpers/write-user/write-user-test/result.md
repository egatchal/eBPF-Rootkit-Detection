# Result — benign write-user-test

**Date:** 2026-11-21
**Program:** `src/self_write_test.bpf.c` → `src/self_write_test.bpf.o`
**Detector:** `ebpfkit-monitor` static mode.
**Status:** **FLAGGED (false positive).**

## What we showed

A legitimate userspace fault-injector — writing a sentinel into the test process's **own**
read buffer, gated to the `wtest` process, hiding nothing — is flagged via
`BpfProbeWriteUser`, the same helper and same `call` instruction ebpfkit uses to falsify
other processes' file reads. The detector cannot tell them apart.

## Checklist

| Item | Status | Evidence |
|------|--------|----------|
| Program compiles to an eBPF `.o` | ✅ | 1168-byte object, `clang -O2 -g -target bpf` (`-g` for BTF: it has a data section) |
| Uses `bpf_probe_write_user` for a legitimate purpose | ✅ | see `src/self_write_test.bpf.c` |
| Detector result (`prog --helper BpfProbeWriteUser`) | ✅ **caught** | program block printed (below) |

## Helper inventory (`report`)

```
eBPF helpers report (detected 1 different helpers):
  - BpfGetCurrentComm:
    * kretprobe/__x64_sys_read: 1
  - BpfProbeWriteUser:
    * kretprobe/__x64_sys_read: 1
```

## Caught signal (`prog --helper BpfProbeWriteUser`)

```
self_write_fault
  SectionName: kretprobe/__x64_sys_read
  Type: BpfProgTypeKprobe
  Helpers:
    - BpfGetCurrentComm: 1
    - BpfProbeWriteUser: 1
```

## Reproduce

```sh
cd benign/watched-helpers/write-user/write-user-test/src
docker run --rm -v "$PWD:/w" -w /w alpine:3.20 \
  sh -c "apk add --no-cache clang llvm && clang -O2 -g -target bpf -c self_write_test.bpf.c -o self_write_test.bpf.o"
docker run --rm -v "$PWD:/samples:ro" ebpfkit-monitor prog \
  --asset /samples/self_write_test.bpf.o --helper BpfProbeWriteUser
```
