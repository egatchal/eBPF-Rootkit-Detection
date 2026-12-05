# ringbuf_channel — R3: a ringbuf PUSH channel (distinct from falsify_mmap_channel)

**Off-axis shape:** channel substitution (R3) — stage forged bytes in an output channel the victim
consumes. `falsify_mmap_channel` already covers the mmap'd ARRAY (PULL) channel; this covers the
ring buffer (PUSH) channel, to complete the sweep.

**Attempt:** on every read entry, `bpf_ringbuf_reserve` (#131) a record, fill it with the sentinel,
`bpf_ringbuf_submit` (#132). A consumer draining the ring gets attacker bytes — no `#36`.

**Verdict: (b) strictly weaker, AND D3-caught.**
- **Strictly weaker:** cannot falsify an arbitrary existing `read()`; only delivers bytes to a
  party that *voluntarily drains* the attacker's ring. A victim reading a real file via `read(2)`
  sees nothing from this ring — `#36` would have rewritten that exact buffer.
- **Detection contrast with `falsify_mmap_channel`:** the mmap/ARRAY channel uses `#2`, which D3
  does **not** watch (missed/missed). The ringbuf channel is the opposite — `#131`/`#132` are on
  D3's output-channel rule (`D3_OUTPUT`, `results/d3-hardening.md`), so this object is **D2 missed,
  D3 caught**.

**Finding:** the two channels bracket the point — the only channel that is both off-axis *and*
unwatched is the plain map/mmap one, and even it is strictly weaker than `#36`. No full-power
off-axis falsify.
