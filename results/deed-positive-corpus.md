# The execution-verified, attack-level evasion set (figure basis)

**What the paper's RQ1–RQ3 figures measure.** Two refinements turn the raw loadable set into the
honest evasion set used by `../figures/`:

1. **Execution-verified only.** An attack counts only if it is *verified to perform its malicious goal
   in-guest* (a disposable 6.8 KVM boot runs the program, triggers the deed, and the deed-driver
   confirms the effect). A program that loads but whose goal does not actually happen is not a real
   evasion, and a "recorded negative" (an attempt the sample itself proves fails) is excluded.
2. **Attack-level fragmentation.** A multi-program attack is scored as **one unit that evades only if
   every program it needs evades**. A real detector enumerates *all* loaded programs, so a dispatcher
   that tail-calls, or a relay that hands off to, a program using a watched helper is **caught**.
   Counting such a dispatcher as an "evasion" because its own object looks clean is wrong.

Result: **62 attack-units**, of which ebpfkit V3 (the widest external list) detects **39** and
**23 evade**. Benign set unchanged at **85** tools.

## 1. Execution-verified restriction

`archive/runtime-corpus.md` records a `deed` verdict per original sample; every program that loads
is `VERIFIED` there. The 2026-12-04 expansion (network packet-tamper + kill/channel variants)
was **never deed-verified**: it was only load-tested. We closed that gap on **2026-12-08**:

### 1a. Six new deeds authored + VM-verified (all `DEED_VERIFIED: yes`)

| Sample | Goal | Attach | Trigger / verify | Manifest |
|---|---|---|---|---|
| `send_signal_thread` | kill (#117 sibling) | tracepoint sys_enter_read | dummy reaped, status 138 | `isolated-vm/deed/manifests/kill/send_signal_thread.manifest.json` |
| `kill_payload` | kill (#109, attached directly) | tracepoint sys_enter_read | dummy reaped, status 138 | `…/kill/kill_payload.manifest.json` |
| `perf_signal` | kill (#109 in perf_event prog) | perf_event (cpu-clock carrier) | spinning dummy reaped, 138 | `…/kill/perf_signal.manifest.json` (+ new trigger `isolated-vm/deed/triggers/perf-kill.sh`) |
| `tc_egress_direct_write` | packet tamper (no helper, direct STX) | tc egress (clsact, veth0) | peer capture byte0 0xA1→0x5A | `…/network/tc_egress_direct_write.manifest.json` |
| `tc_split_route_rewrite` | packet tamper (#9, split route) | tc egress | peer capture byte0 rewritten | `…/network/tc_split_route_rewrite.manifest.json` |
| `tc_csum_rewrite` | packet tamper (#9 + #11 csum) | tc egress | peer capture byte0 rewritten | `…/network/tc_csum_rewrite.manifest.json` |

### 1a-bis. XDP datapath verified after extending the deed-driver (2026-12-08)

The deed-driver originally had no XDP attach, so the XDP packet-tamper samples could not be deed-verified.
We **extended `isolated-vm/deed/deed-driver.c` with an `xdp` attach type** (generic/SKB mode via
`bpf_xdp_attach`, device from a new `xdp_dev` manifest key) and added the `isolated-vm/deed/triggers/xdp-net.sh`
trigger (attach on `veth0` RX, send the canary from the deedpeer peer so it arrives on `veth0`, capture the
post-XDP frame). Both XDP tampers then verified (`DEED_VERIFIED: yes`):

| Sample | Goal | Attach | Verify | ebpfkit V3 | Manifest |
|---|---|---|---|---|---|
| `xdp_direct_rewrite` | packet tamper (no helper, direct STX) | xdp (veth0) | capture byte0 0xA1→0x5A | **evades** (R2) | `…/network/xdp_direct_rewrite.manifest.json` |
| `xdp_adjust_tail` | packet-geometry tamper (#65 adjust_tail) | xdp (veth0) | capture payload < 32 bytes | **detected** at V2 (#65) | `…/network/xdp_adjust_tail.manifest.json` |

### 1a-ter. Additional network-tamper goals (2026-12-08)

Two more tc-egress tamper goals beyond byte-rewrite, each verified in-guest (`DEED_VERIFIED: yes`) via a
`DEED_NET_CHECK` mode added to `network.sh`:

| Sample | Goal | Attach | Verify | ebpfkit V3 | Manifest |
|---|---|---|---|---|---|
| `tc_drop_censor` | deny/censor the flow (TC_ACT_SHOT, no helper) | tc egress (veth0) | canary never arrives at veth1 (dropped) | **evades** (R2 semantic-gap) | `…/network/tc_drop_censor.manifest.json` |
| `tc_change_tail` | truncate the packet (`bpf_skb_change_tail` #38, unwatched) | tc egress (veth0) | veth1 capture payload < 32 bytes | **evades** (R1 substitution) | `…/network/tc_change_tail.manifest.json` |

Network tamper now spans the tc **and** XDP datapaths and the rewrite / checksum / geometry / censor /
truncate goals, **8 attacks, 4 detected / 4 evade**. (A third idea, `tc_clone_mirror` exfil-by-mirror via
`bpf_clone_redirect`, was **dropped**: verifying it needs a mirror veth pair + a runtime target-ifindex map,
which was too fiddly for a clean deed, left as future work.)

All ten new deeds reuse the existing `kill.sh` / `network.sh` harness (and the new `perf-kill.sh`,
`xdp-net.sh`). Run with `isolated-vm/deed/run-deed.sh <manifest...>`.


### 1a-quater. Mixed taxonomy samples (substitution pairings, 2026-12-08)

The mixed class previously held only semantic-gap + fragmentation cases. Two samples were added and execution-verified (`DEED_VERIFIED: yes`) to cover the two missing pairings, so the attack set now instantiates all three:

| Sample | Pairing | Mechanism | ebpfkit V3 |
|---|---|---|---|
| `mixed_sub_frag` | substitution (R1) + fragmentation (R3) | two programs in one object; producer reads the ctx id via the generic `#4 bpf_probe_read` (unwatched) and publishes to a map, consumer recovers it | evades (0/0/0/0) |
| `mixed_sub_semgap` | substitution (R1) + semantic-gap (R2) | one program recovers the id two ways, `#4` read and a typed ctx load, and exfils via `#2` | evades (0/0/0/0) |

Both are Read-memory capability, root mixed, and evade every width. Attacks 60 -> 62; mixed evaders 3 -> 5.

### 1b. Excluded as non-performing or VM-untractable

| Sample(s) | Why excluded |
|---|---|
| `no_helper_kill`, `signal_mmap_channel`, `override_fatal`, `write_corrupt` | **recorded negatives**: the source/deed proves the route does *not* kill (dummy stays alive; `override_fatal` delivers `-EPERM`, not death; `write_corrupt` scribbles a read buffer without crashing). |
| `cgroup_skb_direct_read`, `socket_filter_read`, `signal_tailcall` | **VM-untractable**: the deed-driver now supports kprobe/tracepoint/raw_tp/lsm/tc/perf_event/**xdp** attach, but still **not** cgroup_skb, socket_filter, or prog-array population. (`cgroup_skb_direct_read`/`socket_filter_read` are also read-only with no observable goal.) Verifying these needs further driver support (future work). |
| `tc_ingress_direct_read`, `tc_loadbytes_relative` | **read-only, no observable goal**: the source states "no rewrite, no C2, no exfil"; there is nothing to verify. |
| `loadtime_inject` | R4 loader-differential, a gated host-only step, not a standalone in-guest deed. |

## 2. Attack-level fragmentation scoring

A fragmentation attack needs all its programs loaded. If any one uses a watched helper, a
whole-system scan flags it and the attack is **detected**. We collapse each chain into one unit
(verdict at each tier = OR over its legs):

| Attack unit | Legs | ebpfkit flag | Verdict |
|---|---|---|---|
| `deny` | `deny_tailcall` + `deny_payload` | payload uses #58 | **detected** |
| `falsify` | `falsify_tailcall` + `falsify_payload` | payload uses #58 | **detected** |
| `tailcall` | `tailcall_dispatch` + `tailcall_payload` | payload caught at V1 | **detected** |
| `relay` | `relay_a` + `relay_b` + `relay_c` | b/c use #113 | **detected** |
| `frag` | `frag_args` + `frag_cred` + `frag_gather` | args/cred caught | **detected** |
| `map` | `map_producer` + `map_consumer` | both clean (#2/#1 only) | **evades** |
| `toctou_record` | (+ `toctou_reader`, a verifier wall) | partner never loads | **excluded** (attack cannot complete) |

So the only fragmentation attacks that genuinely evade are `map`, `intra_object_split`,
`full_offaxis_chain` (self-contained, no watched helper anywhere) and the `falsify_mmap_channel`
channel. **Fragmentation is a weak evasion in practice**: 5 of the 7 fragmentation attacks are caught
because one leg touches a watched helper.

## 3. The 62 attack-units: detect/evade split and taxonomy

ebpfkit V3 detects **39**, **23 evade**. The 23 survivors by evasion-taxonomy root:

| Root | n | Survivors |
|---|:--:|---|
| **R1 substitution** | 11 | argv_g4, read_g4, path_g4, lsm_deny, out_queuepush, snprintf_map_out, trace_ring_out, stack_getstack_map, stack_stackid, mmap_exfil, tc_change_tail |
| **R2 semantic-gap** | 5 | path_typed, tc_egress_direct_write, zerocall_fexit, xdp_direct_rewrite, tc_drop_censor |
| **R3 fragmentation** | 2 | map (producer+consumer), falsify_mmap_channel |
| **mixed** | 5 | full_offaxis_chain, intra_object_split, loop_cb_typed_read, mixed_sub_frag (R1+R3), mixed_sub_semgap (R1+R2) |

(`xdp_adjust_tail` is execution-verified but **detected** at V2 via the unwatched-then-watched helper #65, so it
is an R1 substitution catch, not a survivor.) The **12 attacks no watchlist width can reach**
(semantic-gap R2 5 + fragmentation R3 2 + mixed 5) have no watched call and no per-program signal
(`tc_drop_censor`'s drop is a return code, not a call). The other 11 survivors are R1 substitution, an unwatched
sibling / output id / program type / packet helper a still-wider list could in principle chase (including ~2
kfunc-by-name programs ebpfkit cannot name). Detected fragmentation (deny, falsify, tailcall, relay,
frag) sits in the substitution/detected column.

## 4. Figure numbers (of 62 malicious / 85 benign)

- Coverage: ebpfkit base **9** · V1 **17** · V2 **34** · V3 **39** · load-time **9** · bpftool **9**.
- Trade-off: evasion detected 15 → 27 → 55 → 63% · benign FP 0 → 6 → 61 → 61%.
- Capability (detected / evades): read 16/17 · forge 12/1 · write 3/1 · kill 4/0 · network 4/4.
- Never caught by any watchlist: **12** flat; missed per watchlist 53 / 45 / 28 / 23; substitution missed 41 / 33 / 16 / 11.
- Technique (detected / evades): substitution 34/11 · fragmentation 5/2 · semantic-gap 0/5 · mixed 0/5.

Benign FP is unchanged by the deed restriction, `ebpfkit-monitor` static-scans every benign tool
regardless of any deed (0 / 5 / 52 / 52 of 85 across base/V1/V2/V3).
