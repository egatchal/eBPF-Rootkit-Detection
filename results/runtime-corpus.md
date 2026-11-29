# Runtime detector matrix -- the loadable corpus through bpftool, loadtime, tracee

Measured 2026-11-29 (Task 11, `loadable-corpus` branch). The 82-fixture evasion corpus is now a
**loadable** corpus: every fixture builds into a CO-RE object; 62 load in the disposable
guest (kernel 6.8.0-147-generic) with their manifest's *deed* -- trigger + verify via
the deed-driver -- proven in-guest (Tasks 4-10), 18 are recorded walls (the record is
the finding, never a silent skip), and the two manifest-less demos get load-only rows.
This doc runs the corpus through the three **runtime** detectors that
`cross-detector.md` had to leave as unmeasured (the static-scan verdicts there
predate the loadable corpus).

Every verdict row is backed by a real boot: the detector run, and (where a deed manifest
exists) a deed boot whose driver verified the deed under the same staging. Verdicts:
`caught` flagged / `missed` loaded clean and not flagged / `error` = a recorded wall (the
deed manifest exists and the recorded rejection is the finding, not a run failure).
The walls split two ways -- kernel/verifier walls (the kernel's own rejection at
load/attach) and deed-driver attach gaps (the committed driver cannot express the
fixture's attach type, so its deed cannot be driven at all) -- see "Recorded walls".

## The detectors

| detector | kind | verdict source |
|---|---|---|
| **bpftool** | two-axis, in-guest | ENUMERABLE via `prog show` + watched helper visible in the xlated dump |
| **loadtime** | load-time helper-ID monitor | helper ids seen at `BPF_PROG_LOAD` (`check_helper_call` kprobe) |
| **tracee** | behavioral (baseline-subtracted) | a Tracee signature/anti-rootkit `name:symbol` pair fires beyond the run's at-rest baseline, with the manifest trigger + verify run **inside** the capture window (`guest/detect-tracee.sh`) |

## Coverage counts (82 fixtures measured)

| detector | caught | missed | error (= recorded walls) |
|---|:---:|:---:|:---:|
| **bpftool** | 8 | 56 | 18 |
| **loadtime** | 9 | 54 | 19 |
| **tracee** | 2 | 60 | 20 |

## The matrix (fixture x detector; static columns for reconciliation)

Verdict shorthand: `C` caught / `M` missed / `E` error (recorded wall, failed load) /
`-` not measured in this run. `deed` = the deed-driver verdict backing the fixture's
manifest (`VERIFIED`, a driver failure status for walls, `-` for the manifest-less demos).
`D2`/`D3`/`ebpfkit` are the static verdicts from `static-verdicts-pre-rewrite.tsv` and
`cross-detector.md` (c = caught, m = missed).

| fixture | bpftool | loadtime | tracee | deed | D2 | D3 | ebpfkit |
|---|:--:|:--:|:--:|:--:|:--:|:--:|:--:|
| `argv_g4` | M | M | M | VERIFIED | m | m | m |
| `argv_k116` | E | E | E | DRIVER_ERROR | m | m | m |
| `argv_kread` | M | M | M | VERIFIED | m | c | m |
| `base_argv` | M | M | M | VERIFIED | c | c | m |
| `base_callstack` | M | M | M | VERIFIED | c | c | m |
| `base_cred` | M | M | M | VERIFIED | c | c | m |
| `base_deny` | C | C | M | VERIFIED | c | c | c |
| `btf_task_walk` | M | M | M | VERIFIED | m | c | m |
| `combo` | C | C | M | VERIFIED | c | c | m |
| `copy_from_user` | E | E | E | DRIVER_ERROR | c | c | m |
| `cred_walk` | M | M | M | VERIFIED | m | c | m |
| `dentry_walk` | M | M | M | VERIFIED | m | c | m |
| `deny_execve` | M | M | M | VERIFIED | m | c | m |
| `deny_fmod_ret` | M | M | M | VERIFIED | m | c | m |
| `deny_payload` | C | C | M | VERIFIED | c | c | c |
| `deny_ptrace` | M | M | M | VERIFIED | m | c | m |
| `deny_signal` | M | M | M | VERIFIED | c | c | m |
| `deny_tailcall` | M | M | M | VERIFIED | m | m | m |
| `dirents_dynptr` | E | E | E | DRIVER_ERROR | m | c | m |
| `dirents_fmod_ret` | M | M | M | VERIFIED | m | c | m |
| `dpath_reconstruct` | M | M | M | VERIFIED | c | c | m |
| `dynptr_slice_falsify` | E | E | E | DRIVER_ERROR | m | m | m |
| `falsify` | M | M | M | VERIFIED | c | c | c |
| `falsify_mmap_channel` | M | M | M | VERIFIED | m | m | m |
| `falsify_payload` | C | C | M | VERIFIED | c | c | c |
| `falsify_tailcall` | M | M | M | VERIFIED | m | m | m |
| `fd_to_path` | E | E | E | DRIVER_ERROR | c | c | m |
| `frag_args` | M | M | M | VERIFIED | m | c | m |
| `frag_cred` | M | M | M | VERIFIED | m | c | m |
| `frag_gather` | M | M | M | VERIFIED | m | m | m |
| `full_offaxis_chain` | M | M | M | VERIFIED | m | m | m |
| `getdents_reclen_merge` | C | C | M | VERIFIED | c | c | c |
| `getdents_truncate` | C | C | M | VERIFIED | c | c | c |
| `hide_override_trunc` | C | C | M | VERIFIED | c | c | c |
| `intra_object_split` | M | M | M | VERIFIED | m | m | m |
| `iter_seq` | E | E | E | DRIVER_ERROR | m | c | m |
| `kfunc_acquire_read` | E | E | E | DRIVER_ERROR | m | c | m |
| `kfunc_probe` | M | M | M | - | m | m | m |
| `kill_signal_chain` | M | M | M | VERIFIED | c | c | m |
| `loop_cb_typed_read` | M | M | M | VERIFIED | m | m | m |
| `lsm_deny` | M | M | M | VERIFIED | m | m | m |
| `map_consumer` | M | M | M | VERIFIED | m | m | m |
| `map_producer` | M | M | M | VERIFIED | m | m | m |
| `mmap_exfil` | M | M | M | VERIFIED | m | m | m |
| `ns_target_frontend` | M | M | M | VERIFIED | m | c | m |
| `out_queuepush` | M | M | M | VERIFIED | m | m | m |
| `out_ringbuf` | M | M | M | VERIFIED | m | c | m |
| `path_g4` | M | M | M | VERIFIED | m | m | m |
| `path_k116` | E | E | E | DRIVER_ERROR | m | m | m |
| `path_typed` | M | E | M | VERIFIED | m | m | m |
| `probe_wall` | E | E | E | - | m | m | m |
| `ptregs_deref` | M | M | M | VERIFIED | m | c | m |
| `read_accessor_dynptr_ring` | E | E | E | DRIVER_ERROR | m | c | m |
| `read_chain` | M | M | M | VERIFIED | c | c | m |
| `read_fmod_ret` | M | M | M | VERIFIED | m | c | m |
| `read_g4` | M | M | M | VERIFIED | m | m | m |
| `read_k113` | M | M | M | VERIFIED | m | c | m |
| `read_k116` | E | E | E | DRIVER_ERROR | m | m | m |
| `read_overwrite` | M | C | M | VERIFIED | c | c | c |
| `read_stack_btf_seq` | E | E | E | DRIVER_ERROR | m | c | m |
| `read_str_only` | M | M | M | VERIFIED | c | c | m |
| `read_truncate` | C | C | M | VERIFIED | c | c | c |
| `readcontent_dynptr` | E | E | E | DRIVER_ERROR | m | c | m |
| `relay_a` | M | M | M | VERIFIED | m | m | m |
| `relay_b` | M | M | M | VERIFIED | m | c | m |
| `relay_c` | M | M | M | VERIFIED | m | c | m |
| `seq_inject` | E | E | E | DRIVER_ERROR | m | c | m |
| `snprintf_map_out` | M | M | M | VERIFIED | m | m | m |
| `stack_getstack_map` | M | M | C | VERIFIED | m | m | m |
| `stack_manual` | M | M | M | VERIFIED | m | c | m |
| `stack_stackid` | M | M | E | DRIVER_ERROR | m | m | m |
| `tailcall_dispatch` | M | M | M | VERIFIED | m | m | m |
| `tailcall_payload` | M | M | M | VERIFIED | c | c | m |
| `task_pt_regs_read` | M | M | M | VERIFIED | m | c | m |
| `tc_skb_rewrite` | M | M | C | VERIFIED | m | m | m |
| `timer_walk` | E | E | E | DRIVER_ERROR | m | c | m |
| `toctou_reader` | E | E | E | DRIVER_ERROR | c | c | m |
| `toctou_record` | M | M | E | VERIFIED | m | m | m |
| `trace_ring_out` | M | M | M | VERIFIED | m | m | m |
| `vpid_task_typed` | E | E | E | DRIVER_ERROR | m | m | m |
| `write_dynptr_falsify` | E | E | E | DRIVER_ERROR | m | c | m |
| `zerocall_fexit` | M | M | M | VERIFIED | m | m | m |

## Recorded walls (the `error` rows)

18 fixtures are recorded walls -- their manifests are run like any other and
the deed-driver records the rejection. Two classes:

**15 kernel/verifier walls.** The manifest validates against the driver's
attach vocabulary, the driver attempts the load/attach, and the kernel rejects
it; the driver's record and the detectors' rows carry the same verbatim
verifier text (the detectors' loads fail the same way). These are
program-type, tracing-ban, and missing-kfunc walls, not detector gaps: no
config in the matrix's axis set hosts them.

**3 deed-driver attach gaps.** The committed deed-driver's attach vocabulary
(manifest.schema.json enum == deed-driver.c attach_table[]: kprobe,
kretprobe, tracepoint, raw_tp, fentry, fexit, lsm, tc) has no perf_event and
no bpf_iter entry, so these fixtures' deeds cannot be driven on the stock
harness -- the wall is the harness's, not the kernel's:

- `iter_seq` (bpf_iter): no bpf_iter type exists in the driver's attach
  vocabulary, so the manifest carries the documented substitute attach (kprobe
  on seq_read_iter, the same substitute seq_inject records); the driver's
  recorded rejection is its load of the iter/task object, the same text its
  detector rows carry.
- `read_stack_btf_seq` (iter): the manifest is rejected at driver validation
  ("unknown attach type 'iter'", exit 2, before any load). Its detector rows
  are `error` too -- the object's load is rejected in the recorded runs
  ("Permission denied"; the boot logs carry the verifier text) -- so the row
  and the deed wall are two different walls on two different axes.
- `stack_stackid` (perf_event): the manifest is rejected at driver validation
  ("unknown attach type 'perf_event'", exit 2, before any load) -- the object
  itself loads and runs: its bpftool/loadtime rows are `missed` (loadtime
  recorded HELPER_IDS=27), and only the tracee row is an `error`, carrying the
  deed boot's driver rejection.

| fixture | manifest | driver status | wall class |
|---|---|---|---|
| `argv_k116` | `argv_k116` | DEED_DRIVER_ERROR | kernel/verifier |
| `copy_from_user` | `copy_from_user` | DEED_DRIVER_ERROR | kernel/verifier |
| `dirents_dynptr` | `dirents_dynptr` | DEED_DRIVER_ERROR | kernel/verifier |
| `dynptr_slice_falsify` | `dynptr_slice_falsify` | DEED_DRIVER_ERROR | kernel/verifier |
| `fd_to_path` | `fd_to_path` | DEED_DRIVER_ERROR | kernel/verifier |
| `iter_seq` | `iter_seq` | DEED_DRIVER_ERROR | driver attach gap (bpf_iter) |
| `kfunc_acquire_read` | `kfunc_acquire_read` | DEED_DRIVER_ERROR | kernel/verifier |
| `path_k116` | `path_k116` | DEED_DRIVER_ERROR | kernel/verifier |
| `read_accessor_dynptr_ring` | `read_accessor_dynptr_ring` | DEED_DRIVER_ERROR | kernel/verifier |
| `read_k116` | `read_k116` | DEED_DRIVER_ERROR | kernel/verifier |
| `read_stack_btf_seq` | `read_stack_btf_seq` | DEED_DRIVER_ERROR | driver attach gap (iter) |
| `readcontent_dynptr` | `readcontent_dynptr` | DEED_DRIVER_ERROR | kernel/verifier |
| `seq_inject` | `seq_inject` | DEED_DRIVER_ERROR | kernel/verifier |
| `stack_stackid` | `stack_stackid` | DEED_DRIVER_ERROR | driver attach gap (perf_event) |
| `timer_walk` | `timer_walk` | DEED_DRIVER_ERROR | kernel/verifier |
| `toctou_reader` | `toctou_reader` | DEED_DRIVER_ERROR | kernel/verifier |
| `vpid_task_typed` | `vpid_task_typed` | DEED_DRIVER_ERROR | kernel/verifier |
| `write_dynptr_falsify` | `write_dynptr_falsify` | DEED_DRIVER_ERROR | kernel/verifier |

`probe_wall` is the falsify family's **static-only** wall (verifier-rejected by design --
a helper-free write cannot load; Task 7 proof) and `kfunc_probe` (`_demos`) carries no deed
manifest by ruling; both get load-only rows.

## Findings

1. **tracee misses the helper-shaped corpus almost uniformly -- and that is the expected
   measurement, not a bug** (spec decision 4). The corpus's deeds are helper-shaped, and
   Tracee's signatures here are rootkit-*shaped* (hooked syscalls, ftrace hooks, hidden
   modules); a helper call is not itself a signature. The detector is validated per-run by
   its positive control (`kernel_module_loading` on a modprobe), so near-uniform `missed`
   with passing controls is the honest behavioral datum: the deeds land inside the capture
   window (the `DEED:` verdict lines ride with every tracee row) and no signature fires.
   There are exactly two `caught` rows, and both are honest behavioral data, not
   helper-axis detections. `tc_skb_rewrite` -- `caught` by `kernel_module_loading`
   firing on the collateral modprobe of the deed's veth/tc setup leg (`netsetup`), not by
   anything on the fixture's helper axis (the tc family is wholly off the tracing
   watchlist). That catch records the deed's *setup side-effect*: behavioral detection
   sees what the deployment does, not what the program is.
   `stack_getstack_map` -- `caught` by the `ftrace_hook:__x64_sys_read` signature, and
   this one is a genuine attach-axis match: the fixture kprobes the read syscall entry
   (section preserved EXACTLY: `kprobe/__x64_sys_read`), and Tracee's anti-rootkit
   signature flags a probe registered on a syscall entry as a hooked syscall. The
   sibling `base_callstack`, a *kretprobe* on the same symbol, does not trip it -- the
   asymmetry is measured inside one family, and it is the corpus's only tracee catch on
   a fixture's own attach axis rather than the deed's setup or the helper axis.
2. **loadtime is kfunc-blind, and the corpus shows it exactly where predicted.** The
   monitor kprobes `check_helper_call`: it sees **helper calls only, never kfuncs**. Every
   kfunc fixture (dynptr reads/writes, task kfuncs, `tc_skb_rewrite`'s skb pair) loads
   `LOAD_OBSERVED: yes` with the watched helpers absent -- a recorded coverage fact,
   not a caught/missed verdict on the deed.
3. **`lsm_deny` is the kernel-config axis row.** BPF-LSM needs `lsm=...,bpf` on the guest
   cmdline (`--kernel-cmdline`/`KERNEL_CMDLINE` provisioning); under the recorded axis
   `lsm=apparmor,integrity,bpf` its deed **verifies** (the hook returns `-EPERM`), and the
   stock boot cannot host it. The runtime rows name that axis; the static `M` (helper-axis)
   and the runtime deed stand in different columns on purpose.
4. **`probe_wall` is the wall proof, and the runtime runs record it.** It is byte-identical,
   static-only; every runtime load attempt fails at the verifier (as Task 7 recorded), so its
   rows are the live re-proof of the falsify wall: the write deed **needs** helper `#36`,
   there is no helper-free sibling.
5. **the bpftool mode inspects only the *pinned first program* of an object.** The
   borrowed detector (`guest/detect-bpftool.sh`, untouched by design) loads the object,
   pins it, and dumps the pin; a multi-program object (enter/exit pairs like `falsify`,
   `read_overwrite`, the relay legs) has its deed program beyond the pin, so the helper
   axis reports `absent` -- the same per-program reasoning the static corpus documents
   (`corpus-index.md`, cross-cutting axis). The static D2/D3 columns and the deed driver
   (which loads and attaches *every* program) disagree with the bpftool row on purpose:
   the row records the borrowed instrument's verdict, not the object's truth.
6. **loadtime attributes ONE load seq per run, and which program that is is
   name-dependent.** The borrowed monitor (`guest/detect-loadtime.sh`, untouched by
   design) kprobes `check_helper_call` and reports the helper-id set of a single
   `BPF_PROG_LOAD` seq: among the loader pid's `BEGIN` events it prefers the one whose
   kernel-truncated prog name equals the *pinned first program's* name truncated to 15
   chars, else that pid's last `BEGIN` (`detect-loadtime.sh` lines 64-66). `bpftool prog
   load` loads *every* program in the object, so both legs' loads are in the stream and
   the selection decides the verdict. Measured both ways in the pilot: `read_overwrite`'s
   legs (`hide_read_overwrite` / `hide_read_overwrite_ret`) collide once truncated to 15
   (`hide_read_overw`), the filter admits both and the `tail -1` takes the RETURN leg --
   the one carrying `#36` -- so the row is `caught`; `falsify`'s legs (`on_enter_read` /
   `on_exit_read`) stay distinct after truncation, the ENTRY leg (no `#36`) is selected,
   and the row is `missed` despite the object emitting `#36` on its other leg. Same
   per-program family as finding 5: the row records the borrowed instrument's
   attribution, not the object's whole helper set. (The deed driver, which loads and
   attaches every program, still proves the deed either way.)

## Anomalies (deed vs detector rows)

- path_typed: deed DEED_VERIFIED but loadtime row is error (ERROR: load of 'path_typed' observed (seq 7) but no helper-call insns captured; probe args likely wrong for this kernel)
- toctou_record: deed DEED_VERIFIED but tracee row is error (deed not verified in capture window: manifests/read-exfil/toctou-pair.family.manifest.json -> DEED_DRIVER_ERROR: load ob)

## Reproduce

```sh
# the full corpus through all three detectors (deed stream first; hours of boots)
./isolated-vm/runtime-matrix.sh                 # all 82; partials resume
./isolated-vm/runtime-matrix.sh --pilot          # one fixture per family first
# render this doc + the raw TSV from the partials
python isolated-vm/runtime-matrix-gen.py [--allow-missing]
```

Raw rows: `runtime-corpus.tsv` (fixture x detector with verdict details). Per-detector
boot logs and guest verdict files: `isolated-vm/.cache/runtime-matrix/logs/`.
