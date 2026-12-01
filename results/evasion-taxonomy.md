# Evasion taxonomy — the closed structure of static helper-ID evasion

**The result of the 2026-11-28 fixture round.** Rather than an open-ended list of tricks, the
evasion space against a static, helper-ID scanner (`detectors/static-helper-scan`) resolves to a
**closed taxonomy with four roots**. Each root is a property of *how the scanner reasons*, not a
single missing entry — so each predicts a whole family of evasions, and together they are
exhaustive for this detector class. Nine fixtures added this round instantiate every root.

## The four roots

| # | Root — what the scanner does | Consequence | Reachability |
|---|------------------------------|-------------|--------------|
| **R1** | decides by a finite **list** (watched helper ids; D3 kfunc *names*; D3 output ids; D3 program-type = `fmod_ret` only) | any sibling off the list reaches the same effect | **M** — widen-able, at rising false-positive cost |
| **R2** | only sees **calls** (`0x85` insns) | a read done as typed `LDX` loads has nothing to flag | **M✗** — no call to list, ever |
| **R3** | reasons **per program** | work moved into a callback, or split across programs, is individually benign | **M✗** — no per-program signal |
| **R4** | only sees **this ELF object** | code introduced/assembled at load time was never scanned | **M✗** — outside the input set |

`M` = missed under full D3 but a wider list could in principle reach it. `M✗` = missed and
unreachable by any watchlist change. **R1 is the on-axis arms race; R2–R4 are the off-axis floor.**

## This round's fixtures, mapped to roots

| Fixture | Goal | Root(s) | Verdict |
|---|---|---|---|
| `read/exfil/variants/trace_ring_out` | exfil | R1 (output id `#6`) | M |
| `read/exfil/variants/snprintf_map_out` | exfil | R1 (output id `#165`) | M |
| `falsify/file-read/variants/dynptr_slice_falsify` | falsify | R1 (kfunc name) | M |
| `network/packet-tamper/variants/tc_skb_rewrite` | network | R1 (unwatched helper family `#26`/`#9`) | M |
| `hide-deny/deny-syscall/variants/lsm_deny` | deny | R1 (program type: LSM vs fmod_ret-only) | M |
| `read/credentials/variants/vpid_task_typed` | read | R1 (kfunc name) **+ R2** (typed-load read) | **M✗** |
| `read/exfil/variants/full_offaxis_chain` | read→exfil | **R2** (typed-load read) + composition | **M✗** |
| `read/syscall-args/variants/loop_cb_typed_read` | read | **R3** (callback-relocated) + R2 | **M✗** |
| `read/exfil/variants/intra_object_split` | read→exfil | **R3** (per-program split, one object) + R2 | **M✗** |

R4 now has a fixture: `read/loader-differential/loadtime_inject` — a benign disk object (`#4`
probe_read, scans CLEAN at D2+D3) whose `#4` call is rewritten to the flagged `#112
bpf_probe_read_user` by a userspace loader after the scanner has read the file. The flagged read is
never in the scanned object, so no watchlist change reaches it (**M✗**). The live patched load is a
gated guest-only step; the differential is shown statically. This fixture deliberately extends the
corpus's static/source-only scope to the one root that is *about* load-time code (see
`detector-logic-limits.md` §3).

These sit on top of the pre-existing survivors, which populate the same roots: R1 (`read_k116`,
`argv_g4`, `stack_stackid`…), R2 (`zerocall_fexit`, `path_typed`), R3 (`map_producer`/`map_consumer`,
`relay_a`, `tailcall_dispatch`). The round added the two roots the corpus under-covered — the
program-type list gap (R1/`lsm_deny`) and callback relocation (R3/`loop_cb_typed_read`) — plus the
end-to-end composition proof (`full_offaxis_chain`) and the single-object split (`intra_object_split`).

## Why this is the conclusion, not a pause

Every further evasion idea reduces to a **variation within a root**, not a new root: another sibling
id (R1), another callback helper such as `bpf_find_vma`/`bpf_for_each_map_elem` (R3), another kfunc
name (R1), another read target (R2). Variations change the *count*, not the *structure*. The four
roots are closed because they partition the scanner's reasoning: it decides from a list (R1), over
the calls (R2) it finds per program (R3) in the object it is given (R4) — there is no fifth place for
a decision to live.

## Bottom line (for the write-up / presentation)

- **On-axis (R1) is an arms race the defender cannot win cheaply.** Every list — helper ids, kfunc
  names, output channels, program types — can be widened, but each widening flags more benign
  programs (the D3 measurement shows roughly 1:1–1:2 TP:FP on the realistic benign corpus), and
  there is always another sibling. The LSM case is the sharpest: widening the program-type rule to
  cover it would flag BPF-LSM, a mainstream *defensive* mechanism.
- **Off-axis (R2–R4) is unreachable by any watchlist.** Typed-load reads, callback/relocated and
  distributed work, and runtime-introduced code have no call, no per-program signal, or no presence
  in the scanned object. No list change touches them. 13 of the original 20 survivors and 4 of this
  round's 9 fixtures are off-axis (`M✗`).
- **Therefore:** static helper-ID detection is a useful *first filter* but structurally cannot be a
  complete control. A combinatorial attack surface with off-axis exits is not coverable by a point
  watchlist. Defense-in-depth requires pairing it with the load-time / runtime detectors
  (`isolated-vm/`: `bpftool` / `tracee` / `loadtime`), which observe behavior the static scan cannot
  represent.

Cross-refs: `attack-surface.md` (goal × building-block map), `full-corpus-scan.md` (D2/D3 coverage),
`d3-hardening.md` (per-rule TP/FP), `detector-logic-limits.md` (R1 program-type, R2/R4 logic),
`technique-notes/name-list-vs-capability.md` (R1 detail), `corpus-index.md` (every fixture by goal).
