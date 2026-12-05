# tc_tailcall_payload — R3 fragmentation (dispatcher + tail-called payload) + R1

- **Attach type:** tc (clsact). Dispatcher attached at the hook; payload program fd loaded into
  prog-array slot 0 by the harness.
- **Access route:** dispatcher does only `bpf_tail_call` (#12) into the prog array; payload does
  the field update with `bpf_skb_store_bytes` (#9), gated via `bpf_skb_load_bytes` (#26). Work is
  split across the tail-call boundary.
- **Taxonomy root(s):** R3 (per-program fragmentation / distribution) + R1 (unwatched write helper
  in the payload).
- **Watched helpers used:** none. #12, #9, #26 are all outside watch set
  `{36 58 109 112 114 117 147 148 191}` and all D3 sets.
- **Expected verdict:** **MISSED** by ebpfkit-monitor and static-scan D2/D3. The dispatcher shows
  only a tail call; the payload shows only unwatched networking helpers — neither program matches
  a watched id on its own. (Mirrors the `falsify_tailcall` distribution shape, but here even the
  payload uses no watched helper.) No watched helper touched.
- **Build note:** two `SEC("tc")`/`SEC("tc/payload")` programs plus a `BPF_MAP_TYPE_PROG_ARRAY` in
  one object, same map pattern as `falsify_tailcall.bpf.c`; uses `bpf/bpf_helpers.h` prototypes.
