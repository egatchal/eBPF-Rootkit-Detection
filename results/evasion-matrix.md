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
either. The only buffer-free lever is `bpf_override_return`, which is also watched and can
only truncate from the tail. Hence every technique emits a watched helper.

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
| Hide content from read() | truncate return | trailing only | `BpfOverrideReturn` | no |

† The `bpf_iter`/`bpf_seq_write` content path uses no watched helper, but only feeds a reader
already on a BPF-backed fd; redirecting an untouched victim's `read()` to it needs the
walled-off kernel write. See `../variants/falsify-file-read/strategy1-wall/`.

## Bottom line

- **0 of 3 behaviors evade** the helper-based detector as a pure-eBPF attack on an untouched
  victim. The detector's narrow blind spot (it only watches two helpers) holds up here — not
  through cleverness, but because the kernel offers a single write-into-another-process
  primitive and no kernel-write primitive at all.
- **The one escape is Strategy 2** (stage content in a map, have a *cooperating* user-space
  reader deliver it): the in-kernel program emits only benign map ops, but the attack no
  longer fools a fully untouched victim. Documented, not yet built —
  `../variants/falsify-file-read/approach.md`.
- **Real-world tie-in:** LinkPro's hiding uses exactly these watched helpers
  (`bpf_override_return` for self-hiding; a buffer write for `getdents`), so a helper-based
  detector catches it — while its XDP/TC network trigger, in a different helper family, is
  missed by the same query. See `../docs/linkpro.md`.
