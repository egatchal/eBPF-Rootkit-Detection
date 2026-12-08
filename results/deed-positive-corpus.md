# The deed-positive, attack-level evasion corpus (figure basis)

**What the paper's RQ1–RQ3 figures measure.** Two refinements turn the raw loadable corpus into the
honest evasion corpus used by `../figures/`:

1. **Deed-positive only.** An attack counts only if it is *verified to perform its malicious goal
   in-guest* (a disposable 6.8 KVM boot runs the program, triggers the deed, and the deed-driver
   confirms the effect). A program that loads but whose goal does not actually happen is not a real
   evasion, and a "recorded negative" (an attempt the fixture itself proves fails) is excluded.
2. **Attack-level fragmentation.** A multi-program attack is scored as **one unit that evades only if
   every program it needs evades**. A real detector enumerates *all* loaded programs, so a dispatcher
   that tail-calls — or a relay that hands off to — a program using a watched helper is **caught**.
   Counting such a dispatcher as an "evasion" because its own object looks clean is wrong.

Result: **56 attack-units**, of which ebpfkit V3 (the widest external list) detects **38** and
**18 evade**. Benign corpus unchanged at **85** tools.

## 1. Deed-positive restriction

`results/runtime-corpus.md` records a `deed` verdict per original fixture; every program that loads
is `VERIFIED` there. The 2026-12-04 corpus expansion (network packet-tamper + kill/channel variants)
was **never deed-verified** — it was only load-tested. We closed that gap on **2026-12-08**:

### 1a. Six new deeds authored + VM-verified (all `DEED_VERIFIED: yes`)

| Fixture | Goal | Attach | Trigger / verify | Manifest |
|---|---|---|---|---|
| `send_signal_thread` | kill (#117 sibling) | tracepoint sys_enter_read | dummy reaped, status 138 | `isolated-vm/deed/manifests/kill/send_signal_thread.manifest.json` |
| `kill_payload` | kill (#109, attached directly) | tracepoint sys_enter_read | dummy reaped, status 138 | `…/kill/kill_payload.manifest.json` |
| `perf_signal` | kill (#109 in perf_event prog) | perf_event (cpu-clock carrier) | spinning dummy reaped, 138 | `…/kill/perf_signal.manifest.json` (+ new trigger `isolated-vm/deed/triggers/perf-kill.sh`) |
| `tc_egress_direct_write` | packet tamper (no helper, direct STX) | tc egress (clsact, veth0) | peer capture byte0 0xA1→0x5A | `…/network/tc_egress_direct_write.manifest.json` |
| `tc_split_route_rewrite` | packet tamper (#9, split route) | tc egress | peer capture byte0 rewritten | `…/network/tc_split_route_rewrite.manifest.json` |
| `tc_csum_rewrite` | packet tamper (#9 + #11 csum) | tc egress | peer capture byte0 rewritten | `…/network/tc_csum_rewrite.manifest.json` |

All six reuse the existing `kill.sh` / `network.sh` harness (and the new `perf-kill.sh` for the
on-CPU perf case). Run with `isolated-vm/deed/run-deed.sh <manifest...>`.

### 1b. Excluded as non-performing or VM-untractable

| Fixture(s) | Why excluded |
|---|---|
| `no_helper_kill`, `signal_mmap_channel`, `override_fatal`, `write_corrupt` | **recorded negatives** — the source/deed proves the route does *not* kill (dummy stays alive; `override_fatal` delivers `-EPERM`, not death; `write_corrupt` scribbles a read buffer without crashing). |
| `xdp_direct_rewrite`, `xdp_adjust_tail`, `cgroup_skb_direct_read`, `socket_filter_read`, `signal_tailcall` | **VM-untractable** — the deed-driver supports kprobe/tracepoint/raw_tp/lsm/tc/perf_event attach, but **not** XDP, cgroup_skb, socket_filter, or prog-array population. Verifying these needs new driver support (future work). |
| `tc_ingress_direct_read`, `tc_loadbytes_relative` | **read-only, no observable goal** — the source states "no rewrite, no C2, no exfil"; there is nothing to verify. |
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

## 3. The 56 attack-units: detect/evade split and taxonomy

ebpfkit V3 detects **38**, **18 evade**. The 18 survivors by evasion-taxonomy root:

| Root | n | Survivors |
|---|:--:|---|
| **R1 substitution** | 10 | argv_g4, read_g4, path_g4, lsm_deny, out_queuepush, snprintf_map_out, trace_ring_out, stack_getstack_map, stack_stackid, mmap_exfil |
| **R2 semantic-gap** | 3 | path_typed, tc_egress_direct_write, zerocall_fexit |
| **R3 fragmentation** | 2 | map (producer+consumer), falsify_mmap_channel |
| **mixed** | 3 | full_offaxis_chain, intra_object_split, loop_cb_typed_read |

The **structural floor = R2 + R3 + mixed = 8** attacks that *no* helper-list width can reach (no
watched call, no per-program signal). The other 10 survivors are R1 substitution — an unwatched
sibling / output id / program type a still-wider list could in principle chase (including ~2
kfunc-by-name programs ebpfkit cannot name). Detected fragmentation (deny, falsify, tailcall, relay,
frag) sits in the substitution/detected column.

## 4. Figure numbers (of 56 malicious / 85 benign)

- Coverage: ebpfkit base **9** · V1 **17** · V2 **33** · V3 **38** · load-time **8** · bpftool **7**.
- Trade-off: evasion detected 16 → 30 → 59 → 68% · benign FP 0 → 6 → 61 → 61%.
- Capability (detected / evades): read 16/15 · forge 12/1 · write 3/1 · kill 4/0 · network 3/1.
- Floor: missed 47 / 39 / 23 / 18; structural floor **8** flat; substitution missed 39 / 31 / 15 / 10.
- Technique (detected / evades): substitution 33/10 · fragmentation 5/2 · semantic-gap 0/3 · mixed 0/3.

Benign FP is unchanged by the deed restriction — `ebpfkit-monitor` static-scans every benign tool
regardless of any deed (0 / 5 / 52 / 52 of 85 across base/V1/V2/V3).
