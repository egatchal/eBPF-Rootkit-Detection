# send_signal_thread — kill via the thread-directed signal sibling (#117)

**Route attempted (R1 substitution):** end the target without `bpf_send_signal` (#109) by using
its nearest sibling `bpf_send_signal_thread` (#117), the thread-directed signal variant this
kernel's BTF maps.

**Verdict: caught-on-other-helper.**

- `#117` is on the watched set. The detector's threat model treats the signal pair `{#109, #117}`
  as one chokepoint — both are "make a signal happen from eBPF" — so this is **flagged at D2**.
- `#117` is the closest thing the kill goal has to a read-style sibling swap, and it still fails:
  the sibling is itself watched. There is **no unwatched signal helper** to swap to.

**Category:** different watched helper (#117). Confirms the kill chokepoint is a watched *pair*,
not a single id with an uncovered twin.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
