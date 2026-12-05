# tc_ingress_direct_read — R2 direct-access packet read (no helper)

- **Attach type:** tc ingress (clsact, `SEC("tc")`).
- **Access route:** direct packet access — `skb->data`/`skb->data_end` with an explicit
  bounds check, then typed `LDX` loads of the UDP dport and payload byte 0. No helper call.
- **Taxonomy root(s):** R2 (semantic-gap). The read is pointer dereferences, not a `0x85`
  call, so there is no call insn and no helper id for a static scanner to flag.
- **Watched helpers used:** none (none called at all). Watch set `{36 58 109 112 114 117 147 148 191}`.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3 — there is no
  call to list (R2 is unreachable by any watchlist widening). Honest note: no watched or
  widened helper is touched.
