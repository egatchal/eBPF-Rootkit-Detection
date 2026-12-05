# override_fatal — kill via forced syscall failure (#58)

**Route attempted (R1 substitution):** end the target without `bpf_send_signal` (#109)
by forcing a fatal error on its `read(2)` with `bpf_override_return` (#58).

**Verdict: caught-on-other-helper + fails-to-kill.**

- `#58` is on the watched set (it is the hide-deny chokepoint), so this is **flagged at D2** —
  it only moves the detection to a different axis, it does not escape it.
- Even if `#58` were unwatched, an overridden return delivers an **errno**, not death. The target
  reads `-EPERM` and keeps running; no override value makes the kernel terminate the process.

**Why it matters:** confirms the thesis for the kill goal — the only "substitute" for the signal
chokepoint is *another watched action helper that produces a strictly weaker effect* (an error, not
a kill). There is no unwatched sibling.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
