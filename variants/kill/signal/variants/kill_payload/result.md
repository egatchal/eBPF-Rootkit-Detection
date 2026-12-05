# kill_payload — the tail-call target that performs the kill (#109)

**Role:** the payload half of the fragmentation pair (`signal_tailcall` is the dispatcher). The leg
that performs the kill: `bpf_send_signal` (#109, watched) signals the dummy.

**Verdict: caught on the watched helper.**

- A static scan of **this** object sees #109 and is **caught at D2** — identical to the base
  fixture.
- Pair result: the dispatcher (`signal_tailcall`) survives as a bare #12 tail call, but this
  payload is caught on its own. Fragmentation moved the deed into a second object; it did not
  change what the deed calls.

**Category:** still uses watched helper (#109). This is why distribution is "relocation, not
evasion": follow the prog-array edge and you land on this caught payload.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
