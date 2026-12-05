# tc_loadbytes_relative — R1 sibling in the unwatched skb-read family (#68)

- **Attach type:** tc ingress (clsact, `SEC("tc")`).
- **Access route:** `bpf_skb_load_bytes_relative` (#68) — reads packet bytes at an offset
  relative to a header start. A sibling of `bpf_skb_load_bytes` (#26) used by the classic fixture.
- **Taxonomy root(s):** R1 (substitution). #68 is one more member of the networking packet-read
  helper family the tracing watchlist never enumerated.
- **Watched helpers used:** none. #68 is not in watch set `{36 58 109 112 114 117 147 148 191}`,
  not in any D3 output/kread/kfunc set, and there is no tc program-type rule (D3 program-type
  knows only fmod_ret).
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3 — an unwatched
  sibling id. Could in principle be reached only by widening the list (R1 is the on-axis arms
  race), but it is not in the current/widened set. No watched helper touched.
