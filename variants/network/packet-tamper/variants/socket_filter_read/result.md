# socket_filter_read — R1 unwatched skb-read helper from a socket filter

- **Attach type:** socket filter, `BPF_PROG_TYPE_SOCKET_FILTER` (`SEC("socket")`, SO_ATTACH_BPF).
- **Access route:** `bpf_skb_load_bytes` (#26) — same unwatched packet-read helper as the classic
  fixture, from a different program type. Socket filters are read/verdict only (no write
  primitive), so this probe only observes.
- **Taxonomy root(s):** R1 (substitution). The networking read-helper family on an attach type
  the tracing watchlist never modeled.
- **Watched helpers used:** none. #26 is not in watch set `{36 58 109 112 114 117 147 148 191}`,
  not in any D3 set, and there is no socket-filter program-type rule.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3. No watched helper
  touched.
