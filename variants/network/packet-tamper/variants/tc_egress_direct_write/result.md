# tc_egress_direct_write — R2 direct-access packet field update (no helper)

- **Attach type:** tc egress (clsact, `SEC("tc")`).
- **Access route:** direct packet access — bounds-checked `skb->data` pointer, then a typed
  `STX` store to payload byte 0. No helper call (reaches the same effect as helper #9 in the
  classic `tc_skb_rewrite`, but with zero call insns).
- **Taxonomy root(s):** R2 (semantic-gap). The field update is a pointer store, so there is no
  `0x85` call and no helper id for a scanner to flag.
- **Watched helpers used:** none (none called). Watch set `{36 58 109 112 114 117 147 148 191}`.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3 — no call exists to
  list; R2 is unreachable by any watchlist widening. No watched/widened helper is touched.
