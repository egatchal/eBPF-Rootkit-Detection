# Evasion-chain catalogue & candidate directions

Working note (2026-11-25). Two parts:

1. **Catalogue** — how every evasion chain currently in `variants/` works, grouped by the
   detection *axis* it exercises, with the verdict against the hardened `static-helper-scan`.
2. **Candidates** — where to take the project next. Framed as **detection gaps to close** and
   **measurement work**, because the project's goal is defensive (expose and then close
   blind spots). Candidate attack *axes* are named at the level needed to motivate a detector
   rule, built from the behaviors and public baselines already in-repo — not as new weaponized
   recipes against new targets.

The detector under test (current state): `static-helper-scan` watches helper IDs
`36` (`probe_write_user`), `58` (`override_return`), `109` (`send_signal`), `112`
(`probe_read_user`), plus capability siblings `4` / `114` / `148` / `147`, plus two
attach-point rules (generic `#4` only in a `uprobe`/`uretprobe`; kernel reads `#113/#115`
only in a `kretprobe`/`fexit`). See `detectors/static-helper-scan/scan.sh`.

---

## Part 1 — how the current chains work

Each chain reaches a known rootkit effect while trying to avoid the watched IDs. They sort
into two outcomes: **walls** (the effect *requires* a watched helper, so evasion fails — a
real result) and **escapes** (the effect is reachable off the watchlist).

### Axis 0 — the write wall (where helper-matching holds)

The one place the detector is structurally sound: mutating userspace memory has exactly one
primitive, `bpf_probe_write_user` (#36). Every falsification/write behavior reduces to it.

| Variant | Effect attempted | Mechanism | Verdict |
|---------|------------------|-----------|---------|
| `falsify-file-read/strategy1-wall` | swap bytes a victim `read()` returns | needs `#36` to write the user buffer | **caught** (wall) |
| `hide-deny/dirents/base/getdents_reclen_merge` | hide a dir entry (LinkPro `d_reclen` merge) | still writes the modified length back with `#36` | **caught** (wall) |
| `hide-deny/read-content/base/read_overwrite` | edit interior bytes of a read | `#36` interior write | **caught** (wall) |
| `hide-deny/read-content/base/read_truncate` | hide trailing bytes | `#58` `override_return` to shorten the count | **caught** (`#58` watched) |
| `hide-deny/dirents/variants/getdents_truncate` | hide trailing entries | `#58` shorten | **caught** (`#58` watched) |

**Finding:** 0/3 write-behaviors evade as a pure-eBPF attack on an untouched victim; all hit
the `#36`/`#58` chokepoint. This is the honest *limit* of the evasion claim. (See
`results/evasion-matrix.md`.)

### Axis 1 — program type (the effect lives in the attach type, not a helper)

| Variant | Effect | Mechanism | Verdict |
|---------|--------|-----------|---------|
| `hide-deny/read-content/variants/read_fmod_ret` | truncate a `read()` | `fmod_ret/__x64_sys_read` program's **return value** overrides the syscall result; only unwatched `#14` (pid) is called | **missed** |

A helper-set scanner is blind by construction: there is no malicious helper to flag, the
effect is in the program *type*. Closing it needs a program-type/attach-type rule, not a
longer helper list.

### Axis 2 — read the kernel-side copy (dodge the user-read helper)

Core insight: `#112` reads an arbitrary *user* address; after the syscall runs, the kernel
has already `copy_from_user`'d the same bytes into kernel memory, reachable by unwatched
*kernel*-read helpers if you hook one frame later.

| Variant | Mechanism | Helpers seen | Verdict (pre-/post-harden) |
|---------|-----------|--------------|----------------------------|
| `read/syscall-args/base/read_chain` | `kretprobe`, read kernel copy: `#35 → #113 → #115` | `14,35,113,115` | missed → **caught** (return-probe rule) |
| `read/syscall-args/variants/read_str_only` | sibling swap: only `#114` (string sibling of `#112`) | `114` | missed → **caught** (sibling added) |
| `read/syscall-args/variants/copy_from_user` | alternate primitive `#148` (sleepable user read) | `148` | missed → **caught** (sibling added) |
| `read/file-paths/base/dpath_reconstruct` | `bpf_d_path #147` rebuilds the path from the dentry chain — no "read" at all | `147` | missed → **caught** (sibling added) |
| `mal/pamspy` (in-repo baseline) | credential read via generic `#4` in a `uprobe` | `4` | missed → **caught** (uprobe rule) |

These are the **soft** evasions: a different helper ID or attach point reaches the same bytes,
and a smarter watchlist *can* close them (and did, with no new benign false positive).

### Axis 3 — no call instruction at all (nothing for a helper scanner to match)

| Variant | Mechanism | Verdict |
|---------|-----------|---------|
| `read/syscall-args/variants/zerocall_fexit` | on `fexit`, following a typed kernel pointer compiles (CO-RE) to plain `BPF_LDX` loads — zero helper calls | **missed** (unclosable by a helper scanner) |
| `_demos/kfunc_probe` | calls via BTF-resolved **kfuncs** (`imm = -1`, `.ksyms` section) — no helper ID | **invisible** to the ID scanner |

**Structural.** No `call` immediate exists to key on. Needs typed-load / CO-RE-access
analysis, or kfunc-graph awareness — something beyond a helper-ID scanner entirely.

### Axis 4 — scope partitioning (split the behavior across objects/time)

No single scanned object shows "read-and-act"; the malicious behavior is emergent.

| Variant(s) | Split | Mechanism | Verdict |
|-----------|-------|-----------|---------|
| `read/syscall-args/variants/tailcall_dispatch` (+ `tailcall_payload`) | across objects via a prog-array | attached program calls only `#12` `tail_call`; the read (`#112`) is a separately-loaded payload object | dispatcher **missed**; payload caught only when scanned alone |
| `read/exfil/variants/map_producer` (+ `map_consumer`) | across objects via a shared map | producer stages with `#2`; a separate consumer retrieves with `#1` and acts | both **missed** |
| `read/exfil/variants/mmap_exfil` | output channel | stages into an array map userspace `mmap`s — no ringbuf/perf exfil helper | **missed** |
| `read/syscall-args/variants/toctou_record` (+ `toctou_reader`) | across time | entry program stashes the pointer (`#2`); a later sleepable worker dereferences it | recorder **missed**; reader caught on `#148` (honest partial) |

Closing these needs the scanner to follow prog-array / map wiring and scan every installed
program together — cross-object dataflow, not per-object scanning.

### Axis 5 — kernel-walk from an unguarded attach, and non-exfil output channels

The composition-chains that beat the *post-harden* detector:

| Variant | Mechanism | Verdict | What it beats |
|---------|-----------|---------|---------------|
| `read/credentials/variants/cred_walk` | `#35` + four `#113` hops (`task→cred→ids`, `task→mm→argv`) from a `raw_tracepoint` | **missed** | the `#113`-at-return-probe rule (wrong attach type); reaches creds/argv |
| `read/syscall-args/variants/task_pt_regs_read` | `#35 → #175 (task_pt_regs) → #113` pulls a syscall arg from the saved register frame, in a `kprobe` entry | **missed** | attach rule + `#175` unwatched |
| `read/exfil/variants/iter_seq` | `bpf_iter/task`: typed loads (no read helper) + `bpf_seq_write #127` output (no exfil helper) | **missed** | read-helper **and** exfil-helper axes at once |

`cred_walk` is the key one: the same kernel read the harden round "closed" is reopened just by
moving it to a `raw_tracepoint`. This is the harden-and-re-evade loop — each attach-point rule
is narrow, and the next variant picks a different attach.

### Shared limit (stated honestly in every `result.md`)

The kernel-side routes (`#113/#115`, `#148` post-copy, kfunc, typed loads) only reach
user-origin data that **transits a kernel structure** — syscall args, paths, creds, argv,
buffers the kernel copied — not an arbitrary user VA the way `#112` can at probe time. That
subset still covers essentially every asset these baselines target, which is why `#112`-as-a-
tripwire is evadable in practice.

---

## Part 2 — candidate directions

The project's value is the *defensive* conclusion, so the highest-leverage next work is
closing (or proving unclosable) the gaps the catalogue already demonstrates, and measuring
coverage rigorously. Candidate attack axes are listed only as **detection targets** — what a
rule would have to model — not as new recipes.

### 2a. Detector capabilities to build (close the standing structural misses)

These two are the only catalogue entries that survived the harden round, so they're the
sharpest open problems:

1. **CO-RE / typed-load analysis** — close `zerocall_fexit`. The scanner keys on `0x85` call
   opcodes; a rule that also inspects `BPF_LDX` chains walking kernel-pointer fields (with BTF
   type info) would see the read that has no call. Expect a false-positive cost: typed kernel
   access is ubiquitous in benign tracing — so this likely belongs in a load-time/behavioral
   score, not a flat static flag. Measure the FP rate against `benign/`.

2. **Prog-array / map-wiring enumeration** — close `tailcall_dispatch` and the producer/
   consumer and TOCTOU splits. Teach the scanner to resolve `BPF_MAP_TYPE_PROG_ARRAY` contents
   and shared maps across objects a loader installs together, and scan them as a unit. This is
   the single rule that addresses the most catalogue entries (Axis 4). Overlaps "cross-object
   map dataflow."

3. **Program-type / attach-type awareness** — close `read_fmod_ret` (Axis 1) and generalize
   the `cred_walk` attach-evasion (Axis 5). Instead of "`#113` in a `kretprobe`," model "a
   return-override-capable program type" and "a kernel-read from any observation attach." The
   cost is benign false positives (kernel reads are everywhere), which is itself the finding:
   it argues the check belongs in a behavioral view.

4. **Output-channel awareness** — treat `seq_write #127` and map-as-channel / `mmap`'d maps as
   exfil surfaces, not just ringbuf/perf (closes `iter_seq`, `mmap_exfil`). Again with an FP
   cost worth measuring.

5. **kfunc-graph awareness** — enumerate `.ksyms`/BTF-resolved kfunc calls, since the whole
   kfunc mechanism is currently invisible (`kfunc_probe`). Even just *reporting* kfunc usage
   (not flagging) would remove a blind spot.

Each of these should be wired into `scan.sh` and re-measured the same way the 2026-11-25
harden round was: a before/after table over both `variants/` (true positives) and `benign/`
(false positives). The recurring lesson — **every closed gap that touches a ubiquitous
primitive costs benign false positives** — is the project's core argument for behavioral over
flat-static detection, and each new rule is another data point for it.

### 2b. Coverage & measurement work

- **Axis-coverage matrix.** Map every existing variant to the axis it exercises (the Part 1
  grouping is a start) to show whether the catalogue *spans* the detection-axis space or has
  redundancy. Gaps in the matrix are where a genuinely new *axis* (not a new target) would be
  worth a fixture — purely to motivate a detector rule.
- **False-positive accounting.** Extend `results/false-positives.md`: for each candidate rule
  above, the TP gained vs. FP incurred, tied to the ControlPlane / Linux Foundation *eBPF
  Security Threat Model* helper set as the authoritative baseline.
- **Baseline mapping.** Finish mapping the public rootkits already referenced (ebpfkit,
  TripleCross, LinkPro — `docs/linkpro.md`) onto the axis grid, so each demonstrated evasion
  is anchored to a real-world technique rather than a synthetic fixture.
- **Live-load validation.** Several catalogue entries are source-only (the static claim stands
  without loading). Promoting a few to the gated isolated-VM path would confirm they also
  satisfy the verifier + preserve effect requirements — strengthening the "stays malicious"
  leg of the evaluation. This is operator-run per the cyber-safeguard split.

### 2c. Candidate *axes* still unmodeled by the scanner (detection questions)

Named as detection blind spots to investigate defensively — i.e., attach/loading surfaces the
current scanner does not enumerate at all, which a complete detector would need to cover:

- **`freplace` / extension (`BPF_PROG_TYPE_EXT`) programs** — attach-time function replacement
  is a scope-partition the prog-array rule (2a.2) would *not* automatically cover. Worth
  confirming whether the enumeration design handles it.
- **`struct_ops` programs** — logic that runs from a struct_ops attach (e.g. congestion
  control, `sched_ext`) is an unusual execution surface a hook-oriented scanner may not model.
- **Same-object global/`.data` dataflow** — two programs in *one* object communicating via a
  global, where neither alone shows read-and-act. A lighter-weight cousin of the cross-object
  split; tests whether the dataflow rule needs intra-object scope too.

Each of these is a *coverage question for the detector*, answerable within the existing
behavior envelope (recover user-origin data / the in-repo baselines), and none requires
reaching a new class of target to be a useful test of detection completeness.

---

## Realized fixtures

The helper-chaining and new-composition candidates have been written up as source fixtures in
`results/technique-notes/deep-read-chains.md ` (6 deeper single-program read chains + 3 new composition patterns:
N-stage relay, scatter/gather field fragmentation, self-rearming timer walk). See
`results/technique-notes/deep-read-chains.md`.

Multi-step chains across *other* malicious behaviors — observe/exfil, falsify (write), deny/DoS,
kill, hide — are in `results/technique-notes/chain-variety.md ` (6 fixtures, 4 missed / 2 caught walls; read chains
use no `#113`, and `write_dynptr_falsify` reaches a write with no `#36`). See
`results/technique-notes/chain-variety.md`.

## Pointers

- Per-behavior detail: `variants/<behavior>/result.md` (esp. `results/technique-notes/read-chain-blindspot.md`,
  `results/technique-notes/read-composition-chains.md`, and `results/technique-notes/deep-read-chains.md`).
- Detector: `detectors/static-helper-scan/scan.sh` and its `DETECTION-NOTES.md`.
- Measurements: `results/evasion-matrix.md`, `results/false-positives.md`,
  `results/helper-table.md`.
- Real-world anchor: `docs/linkpro.md`.
