# tc_csum_rewrite — R1 two unwatched networking helpers (#9 + #11, with #26 gate)

- **Attach type:** tc egress (clsact, `SEC("tc")`).
- **Access route:** `bpf_skb_store_bytes` (#9) updates the payload byte and `bpf_l4_csum_replace`
  (#11) keeps the UDP checksum consistent; `bpf_skb_load_bytes` (#26) reads the dport for the gate.
- **Taxonomy root(s):** R1 (substitution) — three members of the networking helper family the
  tracing watchlist never enumerated, used together to form a valid update.
- **Watched helpers used:** none. #9, #11, #26 are all outside watch set
  `{36 58 109 112 114 117 147 148 191}`, outside every D3 output/kread/kfunc set, and there is no
  tc program-type rule.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3. No watched helper
  touched.
