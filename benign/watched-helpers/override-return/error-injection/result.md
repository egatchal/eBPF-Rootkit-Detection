# Result — benign error-injection

**Date:** 2026-11-21
**Program:** `src/error_inject.bpf.c` → `src/error_inject.bpf.o`
**Detector:** `ebpfkit-monitor` static mode.
**Status:** **FLAGGED (false positive).**

## What we showed

The detector flags this program via `BpfOverrideReturn` even though the use is a
legitimate, documented fault-injection case (opt-in, gated to our own `errtest` process,
hides nothing, tampers with no other process). → **false positive** → the detector matches
the helper, not malicious intent. Same helper, same `call` instruction ebpfkit uses for
self-defense; the detector cannot tell them apart.

## Checklist

| Item | Status | Evidence |
|------|--------|----------|
| Program compiles to an eBPF `.o` | ✅ | 992-byte `error_inject.bpf.o`, `clang -O2 -target bpf` |
| Uses `bpf_override_return` for a legitimate error-injection purpose | ✅ | see `src/error_inject.bpf.c` |
| Loads/verifies (optional — static scan does not need a kernel) | n/a | static detector parses the ELF only |
| Detector result (`prog --helper BpfOverrideReturn`) | ✅ **caught** | program block printed (below) |

## Helper inventory (`report`)

```
eBPF helpers report (detected 1 different helpers):
  - BpfGetCurrentComm:
    * kprobe/do_sys_openat2: 1
  - BpfOverrideReturn:
    * kprobe/do_sys_openat2: 1
```

## Caught signal (`prog --helper BpfOverrideReturn`)

```
inject_openat_error
  SectionName: kprobe/do_sys_openat2
  Type: BpfProgTypeKprobe
  Helpers:
    - BpfGetCurrentComm: 1
    - BpfOverrideReturn: 1
```

## Reproduce

```sh
cd benign/watched-helpers/override-return/error-injection/src
# compile (container; no local clang needed)
docker run --rm -v "$PWD:/w" -w /w alpine:3.20 \
  sh -c "apk add --no-cache clang llvm && clang -O2 -target bpf -c error_inject.bpf.c -o error_inject.bpf.o"
# scan
docker run --rm -v "$PWD:/samples:ro" ebpfkit-monitor prog \
  --asset /samples/error_inject.bpf.o --helper BpfOverrideReturn
```

