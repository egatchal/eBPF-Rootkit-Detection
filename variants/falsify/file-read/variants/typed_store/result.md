# typed_store — R2: falsify with no helper call (a bare typed store)?

**Off-axis shape:** semantic-gap (R2) — the root that beats a call-based scanner on the read axis
(typed LDX loads have no call to flag). Does the *write* goal have the same exit?

**Attempt:** take the user buffer pointer from the `sys_enter_read` args and overwrite it with a
direct `BPF_STX` store (`w[i] = FAKE[i]`) — no helper, mirror of the typed-load read.

**Verdict: (c) verifier-rejected.**
- A typed LDX *read* is allowed because the verifier can prove the access is safe to read. A STX
  to `ctx->args[1]` is categorically rejected: that pointer is an unbounded `SCALAR_VALUE`, not a
  tracked `PTR_TO_*`, so any store through it is "invalid mem access".
- A BPF program may only STX into bounded kernel memory — map values, stack, packet data — never
  an arbitrary user address. User memory can be written **only** through `#36`, which performs the
  `access_ok` + pagefault handling a raw store cannot.

**Finding:** the read/write asymmetry is a **verifier** property, not a watchlist property. R2 has
no falsify member — the call-less write the scanner couldn't see simply does not exist. Recorded as
a load wall (expected "invalid mem access"), same shape as `seq_inject` / `write_dynptr_falsify`.
