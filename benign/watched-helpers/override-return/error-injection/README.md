# benign: error-injection  (Pair C)

A **legitimate** eBPF program that uses a flagged helper for its intended, documented
purpose — kernel **fault / error injection**. This is the false-positive test: if the
detector flags this, it is matching on the *helper*, not on *malice*.

## Flagged helper used — and why it is legitimate here

| Flagged helper | Legitimate purpose |
|----------------|--------------------|
| `bpf_override_return` (`BpfOverrideReturn`) | Force a kernel function / syscall to return an error, to **test how software handles failures**. This is the helper's *original reason for existing* — it was added to the kernel for fault injection (`CONFIG_BPF_KPROBE_OVERRIDE`, `ALLOW_ERROR_INJECTION`). Standard tools do exactly this: `bpftrace`'s `override()`, BCC's `inject.py`, `failslab`. |

Same helper ebpfkit abuses for self-defense (`kretprobe/__x64_sys_bpf`,
`kretprobe/__x64_sys_getdents64`) — here the *target, consent, and intent* are benign, but
the **bytecode call is identical**. The detector cannot tell them apart.

## What this program does

> Attach to a function marked error-injectable and, under an explicit opt-in condition
> (e.g. only for our own test process / a specific marker), return a chosen error code.
> It instruments a process we own, to test its error handling — it hides nothing and
> tampers with no other process.

- `src/` — eBPF program source (+ loader / demo of a syscall failing on demand).

## Detector outcome (recorded 2026-11-21)

| Detector | Flagged this benign program? | Evidence |
|----------|------------------------------|----------|
| `ebpfkit-monitor` (static, `--helper BpfOverrideReturn`) | ✅ **yes — false positive** | program `inject_openat_error` printed; see `result.md` and `../../results/false-positives.md` |

```sh
# Does it flag a legitimate error-injector? (observed: yes -> false positive)
docker run --rm -v "$PWD/benign/watched-helpers/override-return/error-injection/src:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/error_inject.bpf.o --helper BpfOverrideReturn
```

**Thesis point:** a "flag" here is a **false positive** — the detector penalizes a
legitimate, documented use of the helper, confirming it targets the helper rather than
intent. Mirror image of `../../variants/falsify/` (malice *without* the helper).
