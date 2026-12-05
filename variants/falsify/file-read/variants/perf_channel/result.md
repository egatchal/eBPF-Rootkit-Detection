# perf_channel — R3: a perf-event PUSH channel (third channel shape)

**Off-axis shape:** channel substitution (R3) — completes the sweep after `falsify_mmap_channel`
(map/PULL) and `ringbuf_channel` (ring/drain): the perf event array (push/poll).

**Attempt:** on every read entry, `bpf_perf_event_output` (#25) pushes the sentinel onto a per-CPU
perf ring a consumer `poll()`s — attacker bytes delivered without `#36`.

**Verdict: (b) strictly weaker, AND D3-caught.**
- **Strictly weaker:** cannot falsify an arbitrary existing `read()`; only hands bytes to a party
  that *voluntarily polls* the attacker's perf fd. The victim's own read() buffer is untouched;
  `#36` would have rewritten it in place.
- **Detection:** `#25` is on D3's output-channel rule (`D3_OUTPUT`), so this object is **D2 missed,
  D3 caught** — like `ringbuf_channel`.

**Finding (sweep complete):** every output-channel substitution for falsify is either D3-caught
(perf `#25` / ringbuf `#131/#132` / seq `#126/#127`) or strictly-weaker-and-unwatched (map/mmap
`#2`). None is a full-power off-axis falsify. The channel route never falsifies an existing read —
it only works when the victim opts into the attacker's channel.
