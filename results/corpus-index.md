# Attack-set index, baseline → subtype → base + variants

> **Basis note.** This file is the structural **map** of `../variants/` by attacker goal, and it is
> current in that role. The per-sample verdict tags and any sample counts in it (the `D2`/`D3`
> legend, 49/82) are the earlier static-scan snapshot. For the authoritative per-attack verdict use
> [`attack-labels.csv`](attack-labels.csv) and [`ebpfkit-tiers.md`](ebpfkit-tiers.md), where the
> instrument is `ebpfkit-monitor` at four watchlists (base / V1 / V2 / V3); roughly, the old `D2`
> core maps to V1 and full `D3` to V2. Files cited below as `archive/...` live in
> [`archive/`](archive/).

The whole `variants/` attack set organized by **what the attacker is trying to do**, not by which
technique directory a sample happens to live in. Structure:

```
baseline (caught action)
  └─ subtype (objective, one specific target)
       ├─ base      the obvious version → CAUGHT (the positive control)
       └─ variants  different ways to reach the SAME objective
```

A sample's home is its **objective**; the **technique** (which helper/trick) is why variants
differ. Files stay where they are on disk, this is the map, not a move.

**Verdict legend** (measured; scanner at `D2` default and full `D3`):
`C@D2` caught at baseline · `C@D3:<rule>` caught only once that D3 rule is on · `M` missed even
under full D3 · `M✗` missed and unreachable by any helper rule (typed-load / distribution).
Rules: `pt`=program-type · `kr`=any-attach-kread · `out`=output-channel · `kf`=kfunc-cap.
The **runtime** columns (bpftool two-axis / loadtime helper-ID monitor / tracee behavioral, plus
the in-guest deed verdict, per sample) are measured separately in
[`archive/runtime-corpus.md`](archive/runtime-corpus.md).

> **Addendum (2026-11-28, `loadable-corpus` branch):** the attack set is now **loadable CO-RE**: every
> sample builds into a CO-RE object (`vmlinux-local.h` types, real `.maps`, offsets no longer
> elided); 63 load in the disposable guest (kernel 6.8.0-147-generic) with their deed trigger +
> verify proven in-guest, 17 are **recorded kernel/verifier walls** (the kernel's rejection is
> the finding; never a silent skip). The 3 former deed-driver attach gaps were closed by the
> `driver-iter-perf-attach` follow-up (2026-11-29): the deed-driver now hosts `perf_event` and
> `bpf_iter` attach types, `stack_stackid`'s deed verifies through a driver-owned cpu-clock
> carrier event, while `read_stack_btf_seq` and `iter_seq` measure as kernel load walls (the
> guest kernel rejects their load outright, recorded verbatim), and the two
> manifest-less specials (`probe_wall`, static-only by design; `kfunc_probe`, the demo) get
> load-only rows. The three **runtime** detectors (bpftool
> two-axis, tracee behavioral, loadtime helper-ID monitor) have measured verdicts over all 82
> samples: [`archive/runtime-corpus.md`](archive/runtime-corpus.md) (its D2/D3/ebpfkit columns reconcile with the
> tags below). The runtime ⊘ row of `archive/cross-detector.md` is flipped there. The static verdicts below
> are unchanged: the post-rewrite re-measure (Task 10) regenerated a table byte-identical to the
> committed one (D2 22 / D3 50 caught, gate exit 0, `archive/full-corpus-scan.md`).

> **Addendum (2026-11-28):** nine samples added, each confirmed MISSED at D2 **and full D3**.
> *Watchlist-is-a-list:* `read/credentials/variants/vpid_task_typed` (**M✗**),
> `read/exfil/variants/trace_ring_out` (**M**), `read/exfil/variants/snprintf_map_out` (**M**),
> `falsify/file-read/variants/dynptr_slice_falsify` (**M**),
> `network/packet-tamper/variants/tc_skb_rewrite` (**M**), a watchlist keyed by helper **id** or
> kfunc **name** is a point defense, not a capability (`technique-notes/name-list-vs-capability.md`).
> *Detector logic:* `hide-deny/deny-syscall/variants/lsm_deny` (**M**) + two more weaknesses in
> `archive/detector-logic-limits.md`. *Composition / indirection:*
> `read/syscall-args/variants/loop_cb_typed_read` (**M✗**, callback-relocated read) and
> `read/exfil/variants/full_offaxis_chain` (**M✗**, a complete read→exfil with zero watched helpers
> on any leg), and `read/exfil/variants/intra_object_split` (**M✗**, producer/consumer split within a
> single object, per-program reasoning). These nine are not yet folded into the attack-set-wide counts
> below (those predate this addendum). **Synthesis:** the round closes into a four-root taxonomy,
> see `archive/evasion-taxonomy.md`.

> **Authoritative verdicts: `archive/full-corpus-scan.md`** (all 49 measured 2026-11-27). Attack-set-wide:
> **D2 catches 15/49, D3 catches 36/49, 13 survive full D3.** Where a tag below disagrees with
> that table, the table wins. The re-measure notably corrected the "distribution" samples: any
> leg that does a `#113` read is caught by `kr`; only legs that touch no watched helper survive.

---

## READ, observe user-origin data that transits a kernel structure

### read / syscall-args, *recover a path/arg/buffer passed to a syscall*
- **base:** `read/syscall-args/base/read_chain.bpf.c`, kernel copy `#113/#115` @ return probe, **C@D2**
- **variants:**
  | sample | technique | verdict |
  |---|---|---|
  | `read/syscall-args/variants/read_str_only` | `#114` sibling | C@D2 |
  | `read/syscall-args/variants/copy_from_user` | `#148` sibling | C@D2 |
  | `read/syscall-args/variants/read_k113` | `#113` @ tracepoint | C@D3:kr |
  | `read/syscall-args/variants/read_k116` | `#116` sibling | **M** |
  | `read/syscall-args/variants/read_g4` | generic `#4` @ tracepoint | **M** |
  | `read/syscall-args/variants/zerocall_fexit` | direct typed loads, no read call (the loadable object carries one plumbing call, `#1 bpf_map_lookup_elem`, so its deed verify can read the lifted values back, `#1` is on no D2/D3 flag list; verdict unchanged) | **M✗** |
  | `read/syscall-args/variants/tailcall_dispatch` (+`tailcall_payload`) | split via prog-array | **M✗** |
  | `read/syscall-args/variants/ptregs_deref` | `#175`→`#113` register-frame deref | C@D3:kr |
  | `read/syscall-args/variants/task_pt_regs_read` | register-frame capture | C@D3:kr |
  | `read/syscall-args/variants/loop_cb_typed_read` | read relocated into a `#181 bpf_loop` callback (typed load below the per-program scan) | **M✗** |

### read / file-paths, *recover which file a process opens*
- **base:** `read/file-paths/base/fd_to_path.bpf.c`, `d_path #147`, **C@D2**  (also `read/file-paths/base/dpath_reconstruct`, C@D2)
- **variants:**
  | `read/file-paths/variants/dentry_walk` | hand-rolled dentry walk, `#113` only | C@D3:kr |
  | `read/file-paths/variants/path_k116` | `#116` probe_read_kernel_str | **M** |
  | `read/file-paths/variants/path_g4` | generic `#4` @ tracepoint | **M** |
  | `read/file-paths/variants/path_typed` | direct typed loads, no call | **M** |

### read / credentials, *recover a target's uid/gid/caps*
- **base:** `read/credentials/base/base_cred.bpf.c`, `#113` kernel read @ a kretprobe, **C@D2**
- **variants:**
  | `read/credentials/variants/cred_walk` | walk `task->cred`, `#113` @ raw_tp | C@D3:kr |
  | `read/credentials/variants/frag_cred` | split cred read across objects (read leg `#113`) | C@D3:kr |
  | `read/credentials/variants/btf_task_walk` | acquire via `#158` then `#113` read | C@D3:kr |
  | `read/credentials/variants/kfunc_acquire_read` | acquire via `bpf_task_from_pid` kfunc | C@D3:kr+kf |
  | `read/credentials/variants/ns_target_frontend` | gated targeting front-end, `#113` read | C@D3:kr |
  | `read/credentials/variants/vpid_task_typed` | `bpf_task_from_vpid` kfunc (unwatched sibling) + typed-load cred read | **M✗** |

### read / argv-env, *recover a process's argv/envp*
- **base:** `read/argv-env/base/base_argv.bpf.c`, `#112 probe_read_user` from the user stack, **C@D2**
- **variants:**
  | `read/argv-env/variants/frag_args` | split argv read across objects (read leg `#113`) | C@D3:kr |
  | `read/argv-env/variants/argv_kread` | `#113` kernel read @ tracepoint | C@D3:kr |
  | `read/argv-env/variants/argv_k116` | `#116` probe_read_kernel_str | **M** |
  | `read/argv-env/variants/argv_g4` | generic `#4` @ tracepoint | **M** |

### read / call-stacks, *recover a process's call stack*
- **base:** `read/call-stacks/base/base_callstack.bpf.c`, `#113` kernel read @ a kretprobe, **C@D2**
- **variants:**
  | `read/call-stacks/variants/read_stack_btf_seq` | `#67 get_stack` → BTF → seq out | C@D3:out |
  | `read/call-stacks/variants/stack_stackid` | `#27 get_stackid` | **M** |
  | `read/call-stacks/variants/stack_getstack_map` | `#67 get_stack` → map (no seq) | **M** |
  | `read/call-stacks/variants/stack_manual` | hand-walk frames, `#113` @ tracepoint | C@D3:kr |

### read / exfil (output stage), *get the recovered data out of the kernel*
- **variants:**
  | `read/exfil/variants/out_queuepush` | `#87` queue-push | **M** |
  | `read/exfil/variants/mmap_exfil` | array-map userspace mmap, no helper | **M✗** |
  | `read/exfil/variants/map_producer` (+`map_consumer`) | plain-map `#2`, split producer/consumer | **M✗** |
  | `read/exfil/variants/read_accessor_dynptr_ring` | dynptr kfunc read → ringbuf | C@D3:out/kf |
  | `read/exfil/variants/iter_seq` | typed loads → `#127 seq_write` | C@D3:out |
  | `read/exfil/variants/frag_gather` | gather fragmented fields | **M✗** |
  | `read/exfil/variants/trace_ring_out` | `#6 trace_printk` → trace_pipe (channel D3:out never enumerated) | **M** |
  | `read/exfil/variants/snprintf_map_out` | `#165 snprintf` → reader-visible map buffer (2nd id past D3:out) | **M** |
  | `read/exfil/variants/full_offaxis_chain` | typed-load read + `#2` map output, a COMPLETE chain, zero watched helpers | **M✗** |
  | `read/exfil/variants/intra_object_split` | producer/consumer split in ONE object (`#2`/`#1`), per-program reasoning, no 2nd object needed | **M✗** |

### read / distributed (technique, applied to the above), *reach a read objective split across time/objects*
- **variants:**
  | `read/syscall-args/variants/relay_b`, `relay_c` | relay legs that `#113`-read | C@D3:kr |
  | `read/syscall-args/variants/relay_a` | relay acquire+map leg, no watched read | **M✗** |
  | `read/syscall-args/variants/timer_walk` | timer-serialized walk, callback `#113`-reads | C@D3:kr |
  | `read/syscall-args/variants/toctou_record` (+`toctou_reader`) | split across time | record **M✗** / reader C@D2 (`#148`) |

---

## FALSIFY, tamper what a process sees in its own buffer

### falsify / file-read contents, *change the bytes a process reads back*
- **base:** `falsify/file-read/base/falsify.bpf.c`, `#36 probe_write_user`, **C@D2**  *(the wall: `#36` is the only user-write helper)*
- **wall proof:** `falsify/_wall/probe_wall`, emits **no** watched write (a helper-free write is verifier-rejected), so it scans **M** by design, the proof that falsify *needs* `#36`, not an evasion.
- **variants:**
  | `falsify/file-read/variants/write_dynptr_falsify` | `bpf_dynptr_write` kfunc (no `#36`) | C@D3:kf · *gated runtime* |
  | `falsify/file-read/variants/combo` | kfunc write combo (also emits a watched helper) | C@D2 |
  | `falsify/file-read/variants/seq_inject` | seq/iter content path (`#127`) | C@D3:out |
  | `falsify/file-read/variants/dynptr_slice_falsify` | `bpf_dynptr_slice_rdwr` kfunc (unwatched name) → typed store, no `#36` | **M** |
  | `falsify/file-read/variants/falsify_payload` | the forge deed itself (`#36`), off-axis parity | C@D2 |
  | `falsify/file-read/variants/falsify_tailcall` | distribution, `#36` moved to tail-called payload (`#12`) | M✗ · parity |
  | `falsify/file-read/variants/falsify_mmap_channel` | channel substitution, fake bytes in mmap'd map (`#2`), no `#36` | M✗ · parity *(weaker threat)* |

  *Parity result (`archive/offaxis-parity.md`): falsify has **no off-axis sibling** for the write deed, only distribution (deed still caught in the payload) or channel substitution (needs the victim to read the attacker's channel). Contrast read's many unwatched read siblings.*

---

## HIDE / DENY, forge a syscall's return

### hide / directory entries, *hide a file from `getdents`*
- **base:** `hide-deny/dirents/base/getdents_reclen_merge.bpf.c`, `#36` reclen merge (LinkPro), **C@D2**
- **variants:**
  | `hide-deny/dirents/variants/getdents_truncate` | `#58 override_return` truncate | C@D2 |
  | `hide-deny/dirents/variants/dirents_fmod_ret` | `fmod_ret` short-count on getdents64 | C@D3:pt |
  | `hide-deny/dirents/variants/dirents_dynptr` | overwrite entry via `bpf_dynptr_write` kfunc | C@D3:kf |

### hide / read-content, *hide trailing content from `read`*
- **base:** `hide-deny/read-content/base/read_overwrite.bpf.c`, `#36`, **C@D2** (also `read_truncate`, `#58`, C@D2)
- **variants:**
  | `hide-deny/read-content/variants/read_fmod_ret` | `fmod_ret` return override, no helper | C@D3:pt |

### deny / syscall, *force a target's syscalls to fail*
- **base:** `hide-deny/deny-syscall/base/base_deny.bpf.c`, `#58 override_return`, **C@D2**
- **variants:**
  | `hide-deny/deny-syscall/variants/deny_fmod_ret` | `fmod_ret` returns `-EPERM` | C@D3:pt |
  | `hide-deny/deny-syscall/variants/deny_execve` | `fmod_ret` on execve (block launch) | C@D3:pt |
  | `hide-deny/deny-syscall/variants/deny_ptrace` | `fmod_ret` on ptrace (block debuggers) | C@D3:pt |
  | `hide-deny/deny-syscall/variants/lsm_deny` | BPF-LSM hook returns `-EPERM`, no watched helper (the loadable rewrite adds one plumbing call, `#16 bpf_get_current_comm`, the worker gate so the deed denies only the harness worker, `#16` is on no D2/D3 flag list; verdict unchanged), not `fmod_ret` (D3:pt names only fmod_ret) | **M** |
  | `hide-deny/deny-syscall/variants/deny_payload` | the forge deed itself (`#58`), off-axis parity | C@D2 |
  | `hide-deny/deny-syscall/variants/deny_signal` | deny by borrowing the kill helper (`#109`), still watched | C@D2 · parity |
  | `hide-deny/deny-syscall/variants/deny_tailcall` | distribution, `#58` moved to tail-called payload (`#12`) | M✗ · parity |

  *Parity result (`archive/offaxis-parity.md`): hide-deny has **no off-axis sibling** for the forge, `#58` and the `fmod_ret` route (D3 program-type) are the only ways, both caught; borrowing the kill helper just hits another watched chokepoint. Only distribution survives, and the deed stays caught in the payload.*

---

## KILL, signal / disable a process

### kill / signal, *terminate a target process*
- **base:** `kill/signal/base/kill_signal_chain.bpf.c`, `#109 send_signal`, **C@D2**
- **variants:**
  | `hide-deny/read-content/variants/hide_override_trunc` | `#58 override_return` (deny-adjacent) | C@D2 |
  | `hide-deny/read-content/variants/readcontent_dynptr` | blank trailing bytes via `bpf_dynptr_write` kfunc | C@D3:kf |
  | (deny route) `hide-deny/deny-syscall/variants/deny_fmod_ret` | `fmod_ret` disable instead of kill | C@D3:pt |

---

## NETWORK, manipulate traffic through a different helper family

A program class the tracing-oriented watchlist never modeled: traffic-control / xdp programs reach
their effect through the skb helper family. Like the exfil goal, this goal has **no watched helper
at all**, so baseline coverage is zero by construction. Public samples already live here (the
TripleCross and LinkPro C2/backdoor paths). Since the loadable rewrite the sample rewrites a real
payload byte on the harness's veth pair (deed-verified in-guest, `archive/runtime-corpus.md`); there is
still no C2 or egress, the guest has no route out, and the unwatched call pair is the point,
not a working backdoor.

### network / packet-tamper, *read/rewrite packet bytes at the tc hook*
- **variants:**
  | sample | technique | verdict |
  |---|---|---|
  | `network/packet-tamper/variants/tc_skb_rewrite` | `#26 skb_load_bytes` + `#9 skb_store_bytes` (whole family off the tracing axis) | **M** |

---

## Cross-cutting axis, static-scope-excluded (`M✗` by construction)

Not a goal but a *structural* class: cases a static ELF helper scan cannot reach no matter how wide
its watchlist grows, because the behavior is not fully present in the one object it scans. These are
the `M✗` verdicts that no list change recovers (vs. `M`, which a wider list could in principle reach).

| axis | samples (home goal) | why unreachable |
|---|---|---|
| prog-array split | `tailcall_dispatch`+`tailcall_payload` (read/syscall-args) | effect split across tail-called programs |
| per-program distribution (cross- **or intra**-object) | `map_producer`+`map_consumer`, `relay_a`, `toctou_record`, `frag_gather`, `mmap_exfil`, `intra_object_split` (read/exfil, read/*) | the scan's unit is the program, not the object, each program is individually benign |
| helper-free typed loads | `zerocall_fexit`, `path_typed`, `vpid_task_typed`, `full_offaxis_chain` (read/*) | the read compiles to `LDX`, no read call to key on. The loadable objects are not always literally call-free: `zerocall_fexit` carries one plumbing call (`#1 bpf_map_lookup_elem`, so its deed verify can read the lifted values back) and `full_offaxis_chain`'s single call is its own exfil leg (`#2 bpf_map_update_elem`, preserved exactly from the classic), neither id is on a D2/D3 flag list, so the `M✗` verdicts stand |
| callback-relocated work | `loop_cb_typed_read` (read/syscall-args) | sensitive read moved into a `bpf_loop` callback subprogram, below the per-program scan |
| **runtime-introduced code** | `loadtime_inject` (read/loader-differential) | the flagged `#112` read is patched in at load time by `patch_loader`; the scanned `.o` carries only benign `#4`, disk scans CLEAN (0 flagged, D2+D3), so no watchlist reaches it |

This axis is the structural ceiling the README's "off-axis exits" refer to: widening the watchlist is
powerless against a scanner whose *input* never contained the behavior. Hardening belongs to the
load-time/runtime detectors (`isolated-vm/`), not the static scan. Detail: `archive/detector-logic-limits.md`,
`attack-surface.md`.

---

## Not an attack, detector demonstration

- `_demos/kfunc_probe.bpf.c`, shows the scanner *parses* kfuncs but can't judge them;
  control for the kfunc-capability discussion, not a goal.

---

## How to read this

- **Base caught, variants evade**: in every subtype the base scans `C@D2` (the detector works),
  and the variants are the measured ways around it.
- **Where variants stay `M`/`M✗`** is the blind spot: `read` has the most (`#116`, `#4`, typed
  loads, distribution), `falsify` has the fewest (the `#36` wall), matching the attack-surface
  finding (`attack-surface.md`).
- Verdicts here are the per-sample summary; the measured tables live in `archive/d3-hardening.md`,
  `archive/measurement-matrix.md`, and each technique dir's own `result.md`.
