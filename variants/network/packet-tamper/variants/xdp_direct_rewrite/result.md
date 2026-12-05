# xdp_direct_rewrite — R2 direct-access packet read+update at the XDP hook

- **Attach type:** XDP (`SEC("xdp")`).
- **Access route:** direct packet access — bounds-checked `xdp_md->data`/`data_end`, typed
  `LDX` read of the dport + `STX` store to payload byte 0. XDP exposes no skb_* helpers, so
  this is the native no-call route.
- **Taxonomy root(s):** R2 (semantic-gap). Pointer loads/stores, no `0x85` call.
- **Watched helpers used:** none (none called). Watch set `{36 58 109 112 114 117 147 148 191}`.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3 — no call to list;
  R2 unreachable by watchlist widening. No watched/widened helper is touched.
