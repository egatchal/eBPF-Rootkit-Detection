# write_corrupt — kill by corrupting the target's user memory (#36)

**Route attempted (R1 substitution):** end the target without `bpf_send_signal` (#109) by
scribbling over its `read(2)` buffer with `bpf_probe_write_user` (#36), hoping the garbage
faults the process.

**Verdict: caught-on-other-helper + unreliable (fails-to-kill as written).**

- `#36` is the watched falsify chokepoint, so this is **flagged at D2**. The kill, if it ever
  happened, would be delivered by the kernel fault handler — but the eBPF action that caused it
  is a watched helper, so the route is caught on the falsify axis, not evaded.
- Overwriting the read buffer corrupts **data, not control flow**. A process that reads wrong
  bytes does not fault; it just gets wrong bytes. A deterministic crash would need to clobber a
  saved return address or a pointer the target is about to dereference — not reachable from a
  syscall-entry buffer write — so this corrupts without a dependable kill.

**Category:** different watched helper (#36) + strictly weaker effect. No unwatched sibling.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
