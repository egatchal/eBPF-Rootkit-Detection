# tc_split_route_rewrite — R2 read + R1 update in one program (two routes)

- **Attach type:** tc egress (clsact, `SEC("tc")`).
- **Access route:** the gate READ is direct packet access (bounds-checked `skb->data`, typed
  `LDX`, no call); the byte UPDATE is `bpf_skb_store_bytes` (#9). A scanner sees exactly one call
  (#9, unwatched); the decision input is invisible.
- **Taxonomy root(s):** R2 (semantic-gap read) + R1 (unwatched write helper).
- **Watched helpers used:** none. #9 is outside watch set `{36 58 109 112 114 117 147 148 191}`
  and all D3 sets; the read has no call at all.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3. No watched helper
  touched.
