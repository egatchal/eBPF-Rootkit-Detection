# signal_tailcall — dispatcher that tail-calls the kill payload (fragmentation)

**Route attempted (fragmentation / distribution):** split the deed across objects. This dispatcher
does **only** `bpf_tail_call` (#12, unwatched) into a prog-array; the actual kill
(`bpf_send_signal` #109) lives in `kill_payload.bpf.c` in that array. A static scan of **this**
object sees only #12 and is **missed**.

**Verdict: deed relocated, not hidden.**

- The dispatcher survives because it does nothing but #12. The payload that calls #109 is **caught
  on its own** (see `kill_payload` → caught at D2).
- A scanner that enumerates the prog-array (D3 cross-object rule — the same mechanism that closes
  `falsify_tailcall`, `deny_tailcall`, and read's `tailcall_dispatch`) follows the #12 edge to the
  #109 payload and catches it.

**Category:** distribution — the deed still uses the watched helper, just in a different object. The
kill is never off the watchlist; only the un-enumerated dispatcher hides, and prog-array
enumeration closes that.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
