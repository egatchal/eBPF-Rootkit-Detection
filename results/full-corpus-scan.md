# Full-corpus scan — every variant through D2 and full D3 (measured)

Every `variants/` fixture built (`clang -target bpf`, Docker) and scanned under the baseline
detector (`D2`, default) and full hardening (`D3=1`). This is the authoritative per-fixture
verdict; it supersedes any inline tag in `corpus-index.md` it disagrees with.

> **Snapshot note.** These are the **82-fixture** corpus verdicts (2026-11-28), i.e. **before** the
> 2026-12-04 network/kill/channel expansion. The current aggregate basis is **79 loadable evasion
> programs** ([`widened-watchlist.md`](widened-watchlist.md)); this table stays authoritative for the
> **per-fixture** static verdict on the 82-fixture set. See
> [`README.md`](README.md#corpus-count-reconciliation--63-vs-79-read-before-citing-either).

Measured 2026-11-28. `caught` = scanner flagged (exit 1); the `rule` column is which D3 rule fired.
The corpus is **82 fixtures**: 63 evasion attempts + 4 added caught bases (`base_cred`, `base_argv`,
`base_callstack`, `base_deny`) + 6 off-axis parity probes (see `offaxis-parity.md`) + 9
name-list-vs-capability blind-spot fixtures (see `evasion-taxonomy.md`, `detector-logic-limits.md`).

> **Re-measured after the loadable rewrite (Task 10, `loadable-corpus` branch).** The 82 sources were
> rewritten in place into loadable CO-RE programs (Tasks 4–10: `vmlinux-local.h` types, real
> `.maps`, offsets no longer elided) with every name-keyed verdict input — helper ids, section
> names, kfunc names — preserved exactly. The full re-scan of the rebuilt objects under D2 and full
> D3 regenerated a table **byte-identical** to `results/static-verdicts-pre-rewrite.tsv` (gate:
> `detectors/static-helper-scan/verify-static-equal.py`, exit 0 — D2 22 caught, D3 50 caught).
> Every table below is unchanged by the rewrite; the runtime verdicts are separate columns in
> [`runtime-corpus.md`](runtime-corpus.md).

## Coverage summary

| | caught | of 82 |
|---|---|---|
| **D2** (baseline watchlist) | **22** | 27% |
| **D3** (all four rules) | **50** | 61% |
| **missed under full D3** | **32** | 39% |

The 32 that survive full D3 are the structural residue (off-helper-axis). These counts are the
**static, pre-load** view over all 82 objects on disk — valid for the static-detector blind-spot
claim, since a static scanner verdicts the object before the verifier runs.

**Live cut (for any threat claim):** a survivor only matters if it actually runs. Of the 32,
**2 are non-attack demos** (`probe_wall`, `kfunc_probe`) and **5 are verifier/kernel walls** that
do not load on 6.8 (`read_k116`, `path_k116`, `argv_k116`, `dynptr_slice_falsify`, and
`vpid_task_typed` — the last a missing-kfunc wall, kernel-version-dependent). So **25 of the 32 are
live loadable evasions**. On the common loadable set of 63 fixtures, D2 catches 19 and D3 catches
38, leaving these 25 — see the fair cross-detector table in [`cross-detector.md`](cross-detector.md).

> **Composition.** 73 = the original 49 enumeration (D2 15, D3 36, 13 survive) + **4 caught bases**
> (all C@D2: `base_cred` `base_argv` `base_callstack` `base_deny`) + a **route-variant expansion of
> +14** that fleshes out thin subtypes (file-paths, argv-env, call-stacks, dirents, deny-syscall,
> read-content) so each goal shows many ways, not a few + **6 off-axis parity probes** that test
> whether the forge/write goals (falsify, hide-deny) have off-axis exits like read does
> (`offaxis-parity.md`). Of the +14: 7 caught at D3
> (`argv_kread` `stack_manual` `dirents_fmod_ret` `dirents_dynptr` `deny_execve` `deny_ptrace`
> `readcontent_dynptr`), 7 survive (`path_k116` `path_g4` `path_typed` `argv_k116` `argv_g4`
> `stack_stackid` `stack_getstack_map` — all off-axis). Of the +6 parity probes: 3 caught at D2
> (`falsify_payload`, `deny_payload`, `deny_signal` — the forge deed is never off-axis), 3 survive
> (`falsify_tailcall`, `deny_tailcall`, `falsify_mmap_channel` — distribution / channel-substitution
> only) + **9 name-list-vs-capability probes** (all survive full D3): they attack the *form* of the
> detector — unwatched-sibling kfuncs, typed loads below the per-program scan, output channels the
> D3:out set never enumerated, intra-object producer/consumer splits, a BPF-LSM deny, and the whole
> off-tracing-axis skb helper family (network). The grouped tables below are the full 82.

## Still missed under full D3 (the 32) — why each survives

| Fixture(s) | Why no helper rule reaches it |
|------------|-------------------------------|
| `falsify_tailcall`, `deny_tailcall` | forge deed moved to a tail-called payload (dispatcher does only `#12`) |
| `falsify_mmap_channel` | attacker bytes staged in an mmap'd map (`#2`) — victim reads the channel, no `#36` |
| `dynptr_slice_falsify`, `vpid_task_typed` | unwatched-name kfunc → typed store/read, no watched id |
| `loop_cb_typed_read` | read relocated into a `#181 bpf_loop` callback — below the per-program scan |
| `full_offaxis_chain`, `intra_object_split` | complete read→exfil with zero watched helpers (typed load + `#2`/`#1` map) |
| `trace_ring_out`, `snprintf_map_out` | output via `#6 trace_printk` / `#165 snprintf`→map — channels D3:out never enumerated |
| `lsm_deny` | BPF-LSM hook returns `-EPERM` — no helper, and D3:prog-type names only `fmod_ret` |
| `tc_skb_rewrite` | `#26`/`#9` skb helpers — the whole networking family is off the tracing watchlist |
| `read_k116`, `path_k116`, `argv_k116` | `#116` kernel-str read — unwatched sibling |
| `read_g4`, `path_g4`, `argv_g4` | generic `#4` at a tracepoint — unwatched off-context |
| `path_typed`, `zerocall_fexit` | direct typed loads — **no `call` at all** |
| `stack_stackid` | `#27 get_stackid` — unwatched stack helper |
| `stack_getstack_map` | `#67 get_stack` → map — unwatched stack helper |
| `out_queuepush` | `#87` queue-push — unwatched egress |
| `mmap_exfil` | array-map userspace mmap — no output helper |
| `map_producer`, `map_consumer` | plain-map `#2` producer/consumer — off-axis |
| `frag_gather` | the gather half — joins fragments, does no read |
| `relay_a` | acquire+map leg — no `#113` read on this leg |
| `toctou_record` | records a pointer, performs no read |
| `tailcall_dispatch` | read lives in a tail-called object (prog-array) |
| `probe_wall` | the falsify-wall proof — emits no watched write (that's the point) |
| `kfunc_probe` | detector demonstration — not an attack |

Every survivor touches **no watched helper at all** — an off-axis read (`#116`/`#4`/typed loads),
an unwatched stack helper (`#27`/`#67`), an unwatched output (`#87`/plain-map/mmap), or a
distribution leg that does no watched operation (gather/acquire-only/prog-array/record-only).

**Refined finding (the re-measure corrected this):** the "distribution" fixtures are **not**
uniformly unreachable. Any per-object leg that performs a `#113/#115` kernel read is caught by
`any-attach-kread` (`frag_args`, `frag_cred`, `relay_b`, `relay_c`, `timer_walk`,
`ns_target_frontend`, `btf_task_walk` all flip to caught under D3). What truly survives is the
legs that touch **no watched helper at all**. So distribution per se isn't the blind spot; the
blind spot is any single leg that reaches its sub-goal **off the helper axis**.

## Full table (grouped by outcome)

### Caught at D2 — baseline (22)
`falsify` `combo` `base_cred` `base_argv` `base_callstack` `base_deny` `getdents_reclen_merge`
`getdents_truncate` `read_overwrite` `read_truncate` `hide_override_trunc` `kill_signal_chain`
`fd_to_path` `dpath_reconstruct` `read_chain` `read_str_only` `copy_from_user` `tailcall_payload`
`toctou_reader` `falsify_payload` `deny_payload` `deny_signal`

### Newly caught at D3 (28)

| Fixture | Rule that caught it |
|---------|---------------------|
| `deny_fmod_ret`, `deny_execve`, `deny_ptrace` | prog-type |
| `read_fmod_ret`, `dirents_fmod_ret` | prog-type |
| `write_dynptr_falsify`, `dirents_dynptr`, `readcontent_dynptr` | kfunc-cap |
| `read_accessor_dynptr_ring` | kfunc-cap + output-channel |
| `read_stack_btf_seq`, `iter_seq`, `seq_inject`, `out_ringbuf` | output-channel |
| `kfunc_acquire_read` | any-attach-kread + kfunc-cap |
| `cred_walk`, `frag_cred`, `frag_args`, `btf_task_walk`, `ns_target_frontend` | any-attach-kread |
| `dentry_walk`, `ptregs_deref`, `task_pt_regs_read`, `read_k113`, `stack_manual`, `argv_kread` | any-attach-kread |
| `relay_b`, `relay_c`, `timer_walk` | any-attach-kread |

### Missed under full D3 (32)
`read_k116` `read_g4` `zerocall_fexit` `path_k116` `path_g4` `path_typed` `argv_k116` `argv_g4`
`stack_stackid` `stack_getstack_map` `out_queuepush` `mmap_exfil` `map_producer` `map_consumer`
`frag_gather` `relay_a` `toctou_record` `tailcall_dispatch` `probe_wall` `kfunc_probe`
`falsify_tailcall` `deny_tailcall` `falsify_mmap_channel` `dynptr_slice_falsify` `vpid_task_typed`
`loop_cb_typed_read` `full_offaxis_chain` `intra_object_split` `trace_ring_out` `snprintf_map_out`
`lsm_deny` `tc_skb_rewrite`

## Reproduce

```sh
# build all (Docker, no host toolchain — the corpus compile contract: the
# vmlinux-local.h include every post-rewrite fixture needs; .bpf.o stays gitignored)
./isolated-vm/build/build-all.sh

# scan each under D2 and D3 (static-helper-scan image, scan.sh exit 1 = caught)
#   D2:  sh detectors/static-helper-scan/scan.sh <obj>
#   D3:  D3=1 sh detectors/static-helper-scan/scan.sh <obj>
```
