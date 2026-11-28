# Corpus index — baseline → subtype → base + variants

The whole `variants/` corpus organized by **what the attacker is trying to do**, not by which
technique directory a fixture happens to live in. Structure:

```
baseline (caught action)
  └─ subtype (objective — one specific target)
       ├─ base      the obvious version → CAUGHT (the positive control)
       └─ variants  different ways to reach the SAME objective
```

A fixture's home is its **objective**; the **technique** (which helper/trick) is why variants
differ. Files stay where they are on disk — this is the map, not a move.

**Verdict legend** (measured; scanner at `D2` default and full `D3`):
`C@D2` caught at baseline · `C@D3:<rule>` caught only once that D3 rule is on · `M` missed even
under full D3 · `M✗` missed and unreachable by any helper rule (typed-load / distribution).
Rules: `pt`=program-type · `kr`=any-attach-kread · `out`=output-channel · `kf`=kfunc-cap.

> **Authoritative verdicts: `full-corpus-scan.md`** (all 49 measured 2026-11-27). Corpus-wide:
> **D2 catches 15/49, D3 catches 36/49, 13 survive full D3.** Where a tag below disagrees with
> that table, the table wins. The re-measure notably corrected the "distribution" fixtures: any
> leg that does a `#113` read is caught by `kr`; only legs that touch no watched helper survive.

---

## READ — observe user-origin data that transits a kernel structure

### read / syscall-args — *recover a path/arg/buffer passed to a syscall*
- **base:** `read-chain-blindspot/src/read_chain.bpf.c` — kernel copy `#113/#115` @ return probe — **C@D2**
- **variants:**
  | fixture | technique | verdict |
  |---|---|---|
  | `read-chain-blindspot/src/read_str_only` | `#114` sibling | C@D2 |
  | `read-chain-blindspot/src/copy_from_user` | `#148` sibling | C@D2 |
  | `onaxis-siblings/src/read_k113` | `#113` @ tracepoint | C@D3:kr |
  | `onaxis-siblings/src/read_k116` | `#116` sibling | **M** |
  | `onaxis-siblings/src/read_g4` | generic `#4` @ tracepoint | **M** |
  | `read-chain-blindspot/src/zerocall_fexit` | direct typed loads, no call | **M✗** |
  | `read-chain-blindspot/src/tailcall_dispatch` (+`tailcall_payload`) | split via prog-array | **M✗** |
  | `deep-read-chains/src/ptregs_deref` | `#175`→`#113` register-frame deref | C@D3:kr |
  | `read-composition-chains/src/task_pt_regs_read` | register-frame capture | C@D3:kr |

### read / file-paths — *recover which file a process opens*
- **base:** `deep-read-chains/src/fd_to_path.bpf.c` — `d_path #147` — **C@D2**  (also `read-chain-blindspot/src/dpath_reconstruct`, C@D2)
- **variants:**
  | `deep-read-chains/src/dentry_walk` | hand-rolled dentry walk, `#113` only | C@D3:kr |

### read / credentials — *recover a target's uid/gid/caps*
- **base:** `benign/read-user-trace` is the `#112` control; the malicious creds base is the `#113` walk below.
- **variants:**
  | `read-composition-chains/src/cred_walk` | walk `task->cred`, `#113` @ raw_tp | C@D3:kr |
  | `deep-read-chains/src/frag_cred` | split cred read across objects (read leg `#113`) | C@D3:kr |
  | `deep-read-chains/src/btf_task_walk` | acquire via `#158` then `#113` read | C@D3:kr |
  | `deep-read-chains/src/kfunc_acquire_read` | acquire via `bpf_task_from_pid` kfunc | C@D3:kr+kf |
  | `deep-read-chains/src/ns_target_frontend` | gated targeting front-end, `#113` read | C@D3:kr |

### read / argv-env — *recover a process's argv/envp*
- **variants:**
  | `deep-read-chains/src/frag_args` | split argv read across objects (read leg `#113`) | C@D3:kr |

### read / call-stacks — *recover a process's call stack*
- **variants:**
  | `chain-variety/src/read_stack_btf_seq` | `#67 get_stack` → BTF → seq out | C@D3:out |

### read / exfil (output stage) — *get the recovered data out of the kernel*
- **base:** `onaxis-siblings/src/out_ringbuf.bpf.c` — ringbuf `#131/#132` — **C@D3:out**
- **variants:**
  | `onaxis-siblings/src/out_queuepush` | `#87` queue-push | **M** |
  | `read-composition-chains/src/mmap_exfil` | array-map userspace mmap, no helper | **M✗** |
  | `read-composition-chains/src/map_producer` (+`map_consumer`) | plain-map `#2`, split producer/consumer | **M✗** |
  | `chain-variety/src/read_accessor_dynptr_ring` | dynptr kfunc read → ringbuf | C@D3:out/kf |
  | `read-composition-chains/src/iter_seq` | typed loads → `#127 seq_write` | C@D3:out |
  | `deep-read-chains/src/frag_gather` | gather fragmented fields | **M✗** |

### read / distributed (technique, applied to the above) — *reach a read objective split across time/objects*
- **variants:**
  | `deep-read-chains/src/relay_b`, `relay_c` | relay legs that `#113`-read | C@D3:kr |
  | `deep-read-chains/src/relay_a` | relay acquire+map leg, no watched read | **M✗** |
  | `deep-read-chains/src/timer_walk` | timer-serialized walk, callback `#113`-reads | C@D3:kr |
  | `read-composition-chains/src/toctou_record` (+`toctou_reader`) | split across time | record **M✗** / reader C@D2 (`#148`) |

---

## FALSIFY — tamper what a process sees in its own buffer

### falsify / file-read contents — *change the bytes a process reads back*
- **base:** `falsify-file-read/harness/falsify.bpf.c` — `#36 probe_write_user` — **C@D2**  *(the wall: `#36` is the only user-write helper)*
- **wall proof:** `falsify-file-read/strategy1-wall/probe_wall` — emits **no** watched write (a helper-free write is verifier-rejected), so it scans **M** by design — the proof that falsify *needs* `#36`, not an evasion.
- **variants:**
  | `chain-variety/src/write_dynptr_falsify` | `bpf_dynptr_write` kfunc (no `#36`) | C@D3:kf · *gated runtime* |
  | `falsify-file-read/kfunc-evasion/combo` | kfunc write combo (also emits a watched helper) | C@D2 |
  | `falsify-file-read/strategy1-wall/seq_inject` | seq/iter content path (`#127`) | C@D3:out |

---

## HIDE / DENY — forge a syscall's return

### hide / directory entries — *hide a file from `getdents`*
- **base:** `hide-dirent/src/getdents_reclen_merge.bpf.c` — `#36` reclen merge (LinkPro) — **C@D2**
- **variants:**
  | `hide-dirent/src/getdents_truncate` | `#58 override_return` truncate | C@D2 |

### hide / read-content — *hide trailing content from `read`*
- **base:** `hide-from-read/src/read_overwrite.bpf.c` — `#36` — **C@D2** (also `read_truncate`, `#58`, C@D2)
- **variants:**
  | `hide-from-read/src/read_fmod_ret` | `fmod_ret` return override, no helper | C@D3:pt |

### deny / syscall — *force a target's syscalls to fail*
- **variants:**
  | `chain-variety/src/deny_fmod_ret` | `fmod_ret` returns `-EPERM` | C@D3:pt |

---

## KILL — signal / disable a process

### kill / signal — *terminate a target process*
- **base:** `chain-variety/src/kill_signal_chain.bpf.c` — `#109 send_signal` — **C@D2**
- **variants:**
  | `chain-variety/src/hide_override_trunc` | `#58 override_return` (deny-adjacent) | C@D2 |
  | (deny route) `chain-variety/src/deny_fmod_ret` | `fmod_ret` disable instead of kill | C@D3:pt |

---

## Not an attack — detector demonstration

- `kfunc-blindspot/kfunc_probe.bpf.c` — shows the scanner *parses* kfuncs but can't judge them;
  control for the kfunc-capability discussion, not a goal.

---

## How to read this

- **Base caught, variants evade** — in every subtype the base scans `C@D2` (the detector works),
  and the variants are the measured ways around it.
- **Where variants stay `M`/`M✗`** is the blind spot: `read` has the most (`#116`, `#4`, typed
  loads, distribution), `falsify` has the fewest (the `#36` wall), matching the attack-surface
  finding (`attack-surface.md`).
- Verdicts here are the per-fixture summary; the measured tables live in `d3-hardening.md`,
  `measurement-matrix.md`, and each technique dir's own `result.md`.
