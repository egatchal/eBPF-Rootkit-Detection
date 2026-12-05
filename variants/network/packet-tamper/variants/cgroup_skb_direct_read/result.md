# cgroup_skb_direct_read — R2 direct-access packet read at the cgroup/skb hook

- **Attach type:** cgroup/skb egress, `BPF_PROG_TYPE_CGROUP_SKB` (`SEC("cgroup_skb/egress")`).
- **Access route:** direct packet access — bounds-checked `skb->data`/`data_end`, typed `LDX`
  read of the dport. cgroup_skb is read/verdict only; no helper call.
- **Taxonomy root(s):** R2 (semantic-gap). Pointer loads, no `0x85` call.
- **Watched helpers used:** none (none called). Watch set `{36 58 109 112 114 117 147 148 191}`.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3 — no call to list;
  R2 unreachable by watchlist widening. No watched/widened helper is touched.
