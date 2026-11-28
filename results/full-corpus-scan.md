# Full-corpus scan — every variant through D2 and full D3 (measured)

Every `variants/` fixture built (`clang -target bpf`, Docker) and scanned under the baseline
detector (`D2`, default) and full hardening (`D3=1`). This is the authoritative per-fixture
verdict; it supersedes any inline tag in `corpus-index.md` it disagrees with.

Measured 2026-11-27. `caught` = scanner flagged (exit 1); the `rule` column is which D3 rule fired.
The corpus is **67 fixtures**: 63 evasion attempts + 4 added caught bases (`base_cred`, `base_argv`,
`base_callstack`, `base_deny`).

## Coverage summary

| | caught | of 67 |
|---|---|---|
| **D2** (baseline watchlist) | **19** | 28% |
| **D3** (all four rules) | **47** | 70% |
| **missed under full D3** | **20** | 30% |

The 20 that survive full D3 are the structural residue (off-helper-axis).

> **Composition.** The original enumeration (below) is 49 fixtures (D2 15, D3 36, 13 survive).
> Added since: **4 caught bases** (all C@D2) and a **route-variant expansion of +14** that fleshes
> out thin subtypes (file-paths, argv-env, call-stacks, dirents, deny-syscall, read-content) so
> each goal shows many ways, not a few. The +14: `argv_kread` `stack_manual` `dirents_fmod_ret`
> `dirents_dynptr` `deny_execve` `deny_ptrace` `readcontent_dynptr` caught at D3; `path_k116`
> `path_g4` `path_typed` `argv_k116` `argv_g4` `stack_stackid` `stack_getstack_map` survive (all 7
> off-axis: `#116`/`#4`/typed-loads, `#27`/`#67` unwatched stack helpers). See `corpus-index.md`.

## Still missed under full D3 (the 13) — why each survives

| Fixture | Why no helper rule reaches it |
|---------|-------------------------------|
| `read_k116` | `#116` kernel-str read — unwatched sibling |
| `read_g4` | generic `#4` at a tracepoint — unwatched off-context |
| `zerocall_fexit` | direct typed loads — **no `call` at all** |
| `out_queuepush` | `#87` queue-push — unwatched egress |
| `mmap_exfil` | array-map userspace mmap — no output helper |
| `map_producer`, `map_consumer` | plain-map `#2` producer/consumer — off-axis |
| `frag_gather` | the gather half — joins fragments, does no read |
| `relay_a` | acquire+map stage — no `#113` read on this leg |
| `toctou_record` | records a pointer, performs no read |
| `tailcall_dispatch` | read lives in a tail-called object (prog-array) |
| `probe_wall` | the falsify-wall proof — emits no watched write (that's the point) |
| `kfunc_probe` | detector demonstration — not an attack |

**Refined finding (the re-measure corrected this):** the "distribution" fixtures are **not**
uniformly unreachable. Any per-object leg that performs a `#113/#115` kernel read is caught by
`any-attach-kread` (`frag_args`, `frag_cred`, `relay_b`, `relay_c`, `timer_walk`,
`ns_target_frontend`, `btf_task_walk` all flip to caught under D3). What truly survives is the
legs that touch **no watched helper at all** — a gather/join, an acquire-only stage, a plain-map
or mmap output, or an off-axis read (`#116`/`#4`/typed loads). So distribution per se isn't the
blind spot; the blind spot is any single leg that reaches its sub-goal **off the helper axis**.

## Full table (grouped by outcome)

### Caught at D2 — baseline (15)
`hide_override_trunc` `kill_signal_chain` `fd_to_path` `falsify` `combo` `getdents_reclen_merge`
`getdents_truncate` `read_overwrite` `read_truncate` `copy_from_user` `dpath_reconstruct`
`read_chain` `read_str_only` `tailcall_payload` `toctou_reader`

### Newly caught at D3 (21)

| Fixture | Rule that caught it |
|---------|---------------------|
| `deny_fmod_ret` | prog-type |
| `read_fmod_ret` | prog-type |
| `write_dynptr_falsify` | kfunc-cap |
| `read_accessor_dynptr_ring` | kfunc-cap + output-channel |
| `read_stack_btf_seq` | output-channel |
| `iter_seq` | output-channel |
| `seq_inject` | output-channel |
| `out_ringbuf` | output-channel |
| `kfunc_acquire_read` | any-attach-kread + kfunc-cap |
| `cred_walk` | any-attach-kread |
| `dentry_walk` | any-attach-kread |
| `ptregs_deref` | any-attach-kread |
| `task_pt_regs_read` | any-attach-kread |
| `read_k113` | any-attach-kread |
| `btf_task_walk` | any-attach-kread |
| `frag_args` | any-attach-kread |
| `frag_cred` | any-attach-kread |
| `ns_target_frontend` | any-attach-kread |
| `relay_b` | any-attach-kread |
| `relay_c` | any-attach-kread |
| `timer_walk` | any-attach-kread |

### Missed under full D3 (13)
`read_k116` `read_g4` `zerocall_fexit` `out_queuepush` `mmap_exfil` `map_producer` `map_consumer`
`frag_gather` `relay_a` `toctou_record` `tailcall_dispatch` `probe_wall` `kfunc_probe`

## Reproduce

```sh
# build all (Docker)
docker run --rm -v "$(pwd -W):/w" -w /w debian:12-slim sh -c \
  'apt-get update -qq>/dev/null 2>&1; apt-get install -y -qq clang llvm libbpf-dev>/dev/null 2>&1; \
   for c in $(find variants -name "*.bpf.c"); do o="${c%.c}.o"; \
     clang -O2 -g -target bpf -c "$c" -o "$o" 2>/dev/null \
     || clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c "$c" -o "$o"; done'

# scan each under D2 and D3 (static-helper-scan image, scan.sh exit 1 = caught)
#   D2:  sh detectors/static-helper-scan/scan.sh <obj>
#   D3:  D3=1 sh detectors/static-helper-scan/scan.sh <obj>
```
