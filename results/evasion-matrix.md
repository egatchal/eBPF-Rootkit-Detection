# Evasion matrix — can each behavior evade the helper-based detector?

Consolidated result across the three target behaviors. Detector: `ebpfkit-monitor` static
mode (watched helpers `BpfProbeWriteUser`, `BpfOverrideReturn`). A behavior "evades" only if
it reaches its effect while emitting **neither** watched helper. Evidence is reproducible:
`../variants/scan-helpers.sh` (static helper-set per technique) and
`../variants/falsify-file-read/strategy1-wall/test.sh` (the verifier wall).

## The unifying claim

All three behaviors are the same operation underneath — **change what a process sees in its
own buffer** — and eBPF offers exactly one primitive for that write: `bpf_probe_write_user`.
There is no arbitrary-kernel-write helper, so the read's *source* cannot be redirected
either. For an **interior edit or an insertion**, that helper is unavoidable — no other
helper and no program-type trick can add or rewrite bytes mid-buffer.

**The exception is the tail-truncation subset.** To hide *trailing* content you need not
edit the buffer at all — you can override the syscall's return value. There are two levers
for that, and they differ in detectability:

- `bpf_override_return` (ID 58) — a helper, and **watched** (caught).
- the **`fmod_ret` / `fexit` program type** — the program's return value overrides the
  syscall result with **no helper call at all**, so a helper-set detector is structurally
  blind to it. This is `writeblocker`'s mechanism in `bad-bpf`, and it is confirmed to evade
  (see below). Both levers share the same functional limit: they can only truncate from the
  tail, never remove an interior region.

So the earlier "every technique emits a watched helper" holds for interior edits/insertions
but **fails for trailing hides**: `fmod_ret` reaches that effect with zero watched helpers.

## Matrix

| Behavior | Technique | Reaches effect? | Watched helper emitted | Evades? |
|----------|-----------|-----------------|------------------------|---------|
| Falsify a file read | overwrite buffer (ebpfkit) | yes | `BpfProbeWriteUser` | no |
| Falsify a file read | redirect the read's source | — | (verifier rejects helper-free kernel write) | no (walled) |
| Falsify a file read | seq/iter content path | partial† | none (`BpfSeqWrite`) | †needs fd-redirect (walled) |
| Hide a directory entry | overwrite dirents (ebpfkit) | yes | `BpfProbeWriteUser` | no |
| Hide a directory entry | `d_reclen`-merge (LinkPro) | yes | `BpfProbeWriteUser` | no |
| Hide a directory entry | truncate return | trailing only | `BpfOverrideReturn` | no |
| Hide content from read() | overwrite buffer (ebpfkit) | yes | `BpfProbeWriteUser` | no |
| Hide content from read() | truncate via `bpf_override_return` | trailing only | `BpfOverrideReturn` | no |
| Hide content from read() | **truncate via `fmod_ret` return override** | trailing only | **none** | **YES (static)** ‡ |
| Suppress a write() | fake success via `fmod_ret` (bad-bpf writeblocker) | yes | **none** | **YES (static)** ‡ |

‡ Confirmed to evade the **static helper-set** detectors: `static-scan` reports `missed` on
`../variants/hide-from-read/src/read_fmod_ret.bpf.c` (helpers seen: only `bpf_get_current_pid_tgid`
#14; 0 flagged) and on `bad-bpf`'s `writeblocker`. The evasion is of **helper-based** detection
specifically — a program-type-aware detector would still see `BPF_MODIFY_RETURN`. Runtime
viability (whether `fmod_ret` attaches to `__x64_sys_read` and the kernel honors the override on
a given kernel) is the **gated live-load step** in `../isolated-vm/`, not asserted here.

† The `bpf_iter`/`bpf_seq_write` content path uses no watched helper, but only feeds a reader
already on a BPF-backed fd; redirecting an untouched victim's `read()` to it needs the
walled-off kernel write. See `../variants/falsify-file-read/strategy1-wall/`.

## Scope & limits — how sure is "only `bpf_probe_write_user`"?

The claim is split into a part we **proved** and a part we **enumerated**, so it is not
taken on faith. Reproduce with `../detectors/enumerate-helpers.sh` (and the verifier wall
with `../variants/falsify-file-read/strategy1-wall/test.sh`).

- **Proved (empirical):** eBPF cannot write user or kernel memory *without a helper* — a
  direct store through a pointer is rejected by the verifier (`R1 invalid mem access
  'scalar'`). So the effect must go through some helper (or kfunc).
- **Enumerated (measured on WSL2 6.6):** the kernel `bpf_func_id` enum defines **211**
  helpers. Classifying every write-capable one:
  - **writes another process's user memory → `bpf_probe_write_user`, exactly one;**
  - **writes arbitrary kernel memory → none exist;**
  - all other writers touch packets (`skb/xdp_store_bytes`, `l3/l4_csum_replace`, …), maps
    (`map_update_elem`, `kptr_xchg`), delivery channels (`perf_event_output`,
    `ringbuf_output`, `seq_write`, `skb/xdp_output`), a dynptr (`dynptr_write`, backed by
    map/skb/xdp/ringbuf memory — not an arbitrary user address), or a sysctl buffer. None
    reaches a victim's read/getdents buffer directly.
- **Tooling caveat:** `bpftool feature probe` reports only 187 helpers and **omits**
  `bpf_probe_write_user` and `bpf_override_return` — it is a filtered view, so the
  authoritative enumeration uses the `bpf_func_id` enum, not `feature probe`.
- **Open frontier — kfuncs (partially answered 2026-11-24):** kfuncs are a separate
  BTF-based mechanism, not in the helper enum and not matched by the detector's helper-ID
  scan. **Confirmed:** a single kfunc call makes an object *unanalyzable* by
  `ebpfkit-monitor` — it aborts on the `.ksyms` section and emits no report at all, not even
  the object's ordinary helper calls (`../variants/kfunc-blindspot/`). So kfuncs are a real
  blind spot for this detector (caveat: specific to its 2021-era parser; a modern
  `bpftool`/libbpf may differ). **Still open:** whether any kfunc provides a user/kernel
  *write* primitive (the other half of an actual evasion). Also: the enum was
  read from the container's uapi header (a 6.x header), not a direct readout of the running
  kernel's internal table; they are essentially the same modern set but not proven identical.

## Bottom line

- **Semantic evasion — 0 of 3 behaviors evade.** No behavior reaches its effect using only
  unflagged helpers: the kernel offers a single write-into-another-process primitive
  (`bpf_probe_write_user`) and no kernel-write primitive at all, and kfuncs do not add one.
  Within the helper model, the detector is robust.
- **Operational evasion — yes, via kfunc parser-poison.** You do **not** need to drop the
  flagged helper. Keep `bpf_probe_write_user` doing the work and add a throwaway **kfunc**:
  the `.ksyms` section it introduces crashes `ebpfkit-monitor`'s 2021-era parser, so it never
  reports the flagged write. Demonstrated verifier-accepted **and** detector-missed with the
  write intact (`../variants/falsify-file-read/kfunc-evasion/`). **Caveat (confirmed):** this
  exploits parser brittleness, not a semantic gap. It evades **only** `ebpfkit-monitor`; the
  suite's second static detector, **`bpftool prog dump xlated`, catches it** — it loads the
  program and shows `bpf_probe_write_user` (and the kfuncs) by name. Recommendation for
  defenders: use a load-then-dump tool, handle kfuncs/`.ksyms`, and treat unparseable objects
  as suspicious.
- **The one escape is Strategy 2** (stage content in a map, have a *cooperating* user-space
  reader deliver it): the in-kernel program emits only benign map ops, but the attack no
  longer fools a fully untouched victim. Documented, not yet built —
  `../variants/falsify-file-read/approach.md`.
- **Real-world tie-in:** LinkPro's hiding uses exactly these watched helpers
  (`bpf_override_return` for self-hiding; a buffer write for `getdents`), so a helper-based
  detector catches it — while its XDP/TC network trigger, in a different helper family, is
  missed by the same query. See `../docs/linkpro.md`.

## Note: isolated live testbed

An isolated disposable-VM testbed now exists for live runs (`../isolated-vm/`,
`live-rootkit-testbed.md`). It is validated on benign eBPF only; the genuine-ebpfkit live
verdicts are **pending** (gated, operator-run). It does **not** change any on-disk static claim
in this matrix.
