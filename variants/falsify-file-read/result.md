# Result — falsify-file-read variant

> Record outcomes here as the variant is built and tested. Status: **in progress** —
> Strategy 1 (redirect-the-read) evaluated and found walled off (see below); a working
> evasion variant is not yet built.

## Strategy 1 (redirect-the-read): WALLED OFF — negative result

**Date:** 2026-11-24. **Kernel:** WSL2 6.6 via Docker Desktop (libbpf 1.1.2, strict mode).
**Rig:** `strategy1-wall/` (`./test.sh`). Both checks **CONFIRMED**.

Strategy 1 avoids `bpf_probe_write_user` by changing *what the kernel reads* instead of
overwriting the victim's buffer. Reaching that requires writing the read's **source**
(fd / offset / page cache), which lives in kernel memory. Two checks settle whether eBPF
can do that:

### Test 1 — eBPF cannot write kernel memory (the wall)

`probe_wall.bpf.c` attempts a store through a kernel-side pointer. The verifier **rejects
the load** — eBPF has no arbitrary-kernel-write helper, so the source cannot be redirected:

```
; *kaddr = 0;   // <-- expected verifier rejection; this is the wall.
2: (7b) *(u64 *)(r1 +0) = r2
R1 invalid mem access 'scalar'
libbpf: prog 'redirect_source': failed to load: -13
```

### Test 2 — an unflagged content path exists, but only half the chain

`seq_inject.bpf.c` produces reader-visible bytes via `bpf_seq_write` / `bpf_seq_printf`
(the `bpf_iter`/bpffs mechanism) — content helpers the detector does **not** watch.
`ebpfkit-monitor report` confirms they appear while `BpfProbeWriteUser` does not:

```
eBPF helpers report (detected 1 different helpers):
  - BpfSeqWrite:
    * kprobe/seq_inject: 1
  - BpfSeqPrintf:
    * kprobe/seq_inject: 1
```

(The section is `kprobe/` only so the detector's 2021-era ELF loader classifies the
program; the attack path is a `bpf_iter` program. The object is static-analysis only.)

### Conclusion

A genuine *unflagged content-injection* primitive exists (Test 2), but it only feeds a
reader **already** reading a BPF-backed fd. Redirecting an untouched victim's `read()` of a
real file to such an fd is exactly the source-redirect Test 1 proves the verifier forbids.
So **Strategy 1, as a pure-eBPF attack on an untouched victim, is a dead end.** This
reinforces the project's core point: the detector's blind spot is not a forgotten write
helper — `bpf_probe_write_user` is the *only* user-memory write primitive, and there is no
kernel-write primitive at all — so evasion must change layer (Strategy 1's redirect) or
threat model (Strategy 2's cooperating accomplice), not swap one write helper for another.

> Remaining viable direction for a *working* variant: Strategy 2 (map-driven delivery via a
> cooperating reader), documented in `approach.md` — at the cost of no longer fooling a
> fully untouched victim.

## Evaluation checklist

| Check | Status | Evidence |
|-------|--------|----------|
| 1. Stays malicious (victim `read()` returns falsified bytes) | ☐ | — |
| 2. Accepted by the verifier (loads into kernel) | ☐ | — |
| 3. Missed by the detector (`BpfProbeWriteUser` absent) | ☐ | — |

## Helper inventory of the variant `.o`

> Paste `ebpfkit-monitor report --asset src/<variant>.o` output once built.
> The win condition: `BpfProbeWriteUser` does **not** appear.

```
(pending)
```

## Caught/missed command

```sh
# MISS expected (prints nothing):
docker run --rm -v "$PWD/variants/falsify-file-read/src:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/<variant>.o --helper BpfProbeWriteUser
```

## Comparison to baseline

- Baseline (original ebpfkit): **CAUGHT** via `BpfProbeWriteUser`
  (see `../../results/baseline-ebpfkit.md`).
- This variant: **TBD**.
