# False positives on a real-world network-datapath corpus

**What this adds.** `false-positives-realworld.md` measured the false-positive cost of the D3
hardening on 55 production *tracing* tools (`libbpf-tools`). This note does the same for the
**network axis**: it widens the watchlist onto the datapath packet helpers (the `D4_NET` toggle) to
catch the network-tamper fixtures, then measures the false-positive rate that widening imposes on a
population of real, in-the-wild **benign datapath** eBPF.

**Headline.** Widening the watchlist to the packet helpers catches **6 of 10** network-tamper
fixtures (the helper-using ones; the 4 direct-packet-access fixtures call no helper and stay
missed). The same widening flags **8 of 30 (27%)** benign datapath objects, up from **1 of 30** at
baseline. Catching network substitution on the helper axis costs a 27% false-positive rate on
ordinary packet-processing eBPF.

## The widened watchlist (`D4_NET`)

`detectors/static-helper-scan` with `D4_NET=1` adds the datapath packet read/write helpers to the
flagged set: `bpf_skb_store_bytes` (#9), `bpf_l3_csum_replace` (#10), `bpf_l4_csum_replace` (#11),
`bpf_skb_load_bytes` (#26), `bpf_xdp_adjust_tail` (#65), `bpf_skb_load_bytes_relative` (#68). These
are the helpers the R1 (substitution) network fixtures use to read/rewrite packet contents.

## Malicious side — the 10 network-tamper fixtures

Scanned at `D3 + D4_NET`:

| Outcome | Count | Fixtures |
|---|:--:|---|
| **Caught** (R1 — uses a packet helper) | 6 | `socket_filter_read` (#26), `tc_loadbytes_relative` (#68), `tc_csum_rewrite` (#9/#11), `tc_split_route_rewrite` (#9), `xdp_adjust_tail` (#65), `tc_tailcall_payload` (#9) |
| **Missed** (R2 — direct packet access, no helper) | 4 | `tc_ingress_direct_read`, `tc_egress_direct_write`, `xdp_direct_rewrite`, `cgroup_skb_direct_read` |

Widening the list closes only the substitution (helper) network techniques. The direct
`data`/`data_end` pointer access ones reach the same packet read/write with no call, so no watchlist
width reaches them — the same structural floor seen on the read axis.

## Benign side — 30 real datapath objects

**Corpus:** 30 kernel-side CO-RE objects compiled (Docker, clang 14, `-O2 -g -target bpf`,
`-D__TARGET_ARCH_x86`) from two canonical public sources, nothing run:

- **xdp-tutorial** (`github.com/xdp-project/xdp-tutorial` @ `4e2bf5658434e8ae12f281b9b182bb188766a319`) — 16 objects.
- **Linux kernel selftests/bpf** (`torvalds/linux` v6.8 @ `e8f897f4afef0031fe618a8e94127a0934896aba`,
  `tools/testing/selftests/bpf/progs`) — 14 datapath objects (`test_cls_redirect`, `test_l4lb`,
  `xdp_synproxy_kern`, `test_tc_neigh`, the `test_xdp_adjust_tail_*` pair, etc.).

Objects live under `benign/network/`, each group with a `SOURCES.md` (project, pinned commit, build
command).

| Verdict | Flagged | of 30 | rate |
|---|:--:|:--:|:--:|
| **D3 baseline** | 1 | 30 | 3% |
| **D3 + D4_NET** | 8 | 30 | **27%** |

The 7 newly flagged by widening are all legitimate packet processors using the watched helpers:
`test_cls_redirect` (#9/#10/#26), `test_tc_neigh` (#9), `xdp_synproxy_kern` (#65), `skb_load_bytes`
(#26), `test_xdp_adjust_tail_grow` / `test_xdp_adjust_tail_shrink` (#65), and xdp-tutorial's
`experiment01-tailgrow` (#65). A broader packet-helper set (e.g. adding `#28 bpf_csum_diff`,
`#44 bpf_xdp_adjust_head`, which more of these tools use) would raise the benign rate further.

## Finding

The network capability reproduces the read-axis result exactly:

1. **Widening catches substitution** — 6 of 10 network fixtures, the helper-using ones.
2. **Widening cannot reach the structural floor** — the 4 direct-packet-access fixtures call no
   helper, so they stay missed at every watchlist width.
3. **Widening floods false positives** — 27% of real benign datapath eBPF is flagged, because the
   packet helpers (`#9`/`#26`/`#65`) are the ordinary vocabulary of every tc/XDP tool.

A helper watchlist is sound for the capabilities the verifier forces through a single helper
(write/forge/kill); on the capabilities with many routes — read and network — widening the list only
chases the substitution slice, at a false-positive cost, and never reaches the direct-access floor.

## Reproduce

```sh
# malicious network fixtures at D3 + network helpers
for o in variants/network/packet-tamper/variants/*/*.bpf.o; do
  D3=1 D4_NET=1 docker run --rm -e D3 -e D4_NET -v "$(dirname "$(pwd -W)/$o"):/samples:ro" \
    static-helper-scan "/samples/$(basename "$o")" >/dev/null 2>&1 \
    && echo "missed $o" || echo "caught $o"
done

# benign datapath corpus, baseline vs widened
for o in $(find benign/network -name '*.o'); do
  D3=1        docker run --rm -e D3          -v "$(dirname "$(pwd -W)/$o"):/samples:ro" static-helper-scan "/samples/$(basename "$o")" >/dev/null 2>&1; echo "base=$?  $o"
  D3=1 D4_NET=1 docker run --rm -e D3 -e D4_NET -v "$(dirname "$(pwd -W)/$o"):/samples:ro" static-helper-scan "/samples/$(basename "$o")" >/dev/null 2>&1; echo "wide=$?  $o"
done
```
