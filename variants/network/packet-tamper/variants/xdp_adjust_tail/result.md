# xdp_adjust_tail — R1 unwatched XDP geometry helper (#65) + R2 gate

- **Attach type:** XDP (`SEC("xdp")`).
- **Access route:** direct-access read for the canary gate (no call), then `bpf_xdp_adjust_tail`
  (#65) trims the packet tail — a packet-length change via an XDP-family helper. The program
  returns without accessing data after the adjust, so no pointer re-validation is needed.
- **Taxonomy root(s):** R2 (semantic-gap gate read) + R1 (unwatched XDP helper #65).
- **Watched helpers used:** none. #65 is outside watch set `{36 58 109 112 114 117 147 148 191}`,
  outside every D3 set, and there is no XDP program-type rule.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3. Shows the networking
  blind spot covers packet-sizing helpers, not only byte stores. No watched helper touched.
