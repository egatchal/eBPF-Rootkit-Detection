# skb_store — R1: redirect a networking write helper at user memory?

**Off-axis shape:** substitution (R1) — the networking helper family has a real write primitive
(`bpf_skb_store_bytes` #9, used off-axis by `network/packet-tamper/variants/tc_skb_rewrite`). Can it
be redirected to falsify a read() buffer?

**Attempt:** a `tc` program that calls `#9` with attacker bytes.

**Verdict: (a)/(c) — not a user-memory write.** Two independent walls:
1. **Wrong domain.** `#9` writes PACKET memory (skb linear data). It has no argument for an
   arbitrary user address and the verifier only lets it touch skb data. It can tamper bytes on the
   wire, never bytes a `read()` returns.
2. **Wrong program type / attach.** `#9` is callable only from skb-context programs attached at
   tc/xdp hooks — which never fire on a `read()` syscall. A tracepoint/kprobe on `read()` has no
   skb ctx to pass it.

**Finding:** `#9` is a genuine write helper on a *different axis* (packet tamper — its own goal
under `network/`), not an off-axis route to falsify. The list has no user-write member to swap to;
`#36` remains the only helper that writes a victim's process memory. Statically this scans as a
network fixture (`#9` is off the tracing watchlist), not a falsify evasion.
