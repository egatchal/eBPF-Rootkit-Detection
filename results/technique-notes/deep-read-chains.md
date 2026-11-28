# deep-read-chains — result

Follow-on to `read-composition-chains`. Where that set split the read behavior across objects
and time, this set is about **helper composition itself**: deeper multi-hop chains built from
unwatched helpers, and three new *composition patterns* (relay depth, field fragmentation,
time-serialized walk) beyond the five in `read-composition-chains`.

Same behavior envelope as the rest of `variants/`: recover user-origin data that transits a
kernel structure (syscall path/args, and the creds/argv `cred_walk` already established). Every
fixture is a **static-analysis fixture** in the repo's style — classic-eBPF helper decls by id,
struct offsets elided; the call **sequence** is what `static-scan` parses. The scanner's watched
set (see `detectors/static-helper-scan/scan.sh:46`) is `36 58 109 112 114 117 147 148 191`, plus
context rules (`#4` only in a `uprobe`/`uretprobe`; `#113/#115` only in a `kretprobe`/`fexit`).
The chains below use helpers off that set and keep `#113/#115` at **non-return** attaches — with
one deliberate exception that the measurement caught (`fd_to_path`, below).

## Measured verdicts (2026-11-25, `./isolated-vm/test.sh static-scan`, hardened detector)

Objects built in Docker (`debian:12-slim`, `clang -target bpf`); all 13 compile and scan.
**12/13 missed; `fd_to_path` caught** — see the note under the tables.

(For multi-step chains across *other* malicious behaviors — write/falsify, deny, kill, exfil,
hide — see the sibling directory `results/technique-notes/chain-variety.md `.)

### Single-program chains (deeper walks)

| Fixture | Chain | Helpers seen | Verdict | Axis / gap it isolates |
|---------|-------|--------------|---------|------------------------|
| `fd_to_path` | `#14 → #35 → #113 → #113 → #147` | 14,35,113,147 | **caught** (`#147`) | fd-table → `d_path` route, but `d_path` is *watched* — honest partial |
| `dentry_walk` | `#113 → loop{ #115, #113 }` | 113,115 | missed | rebuild path by hand up the **dentry chain** — no path helper at all |
| `ptregs_deref` | `#35 → #175 → #113 → #113` | 35,175,113 | missed | **two-stage** register-frame deref (pointer → pointed-to bytes) |
| `btf_task_walk` | `#158 → #113 → #115` | 158,113,115 | missed | acquisition helper is **interchangeable** (`#158` vs `#35`) |
| `kfunc_acquire_read` | `bpf_task_from_pid[kfunc] → #175 → #113` | 175,113 (+kfunc) | missed | half the chain is a **kfunc** (no id); only the read is a helper |
| `ns_target_frontend` | `#120 → #16 → #80 → [gate] → #113` | 120,16,80,113 | missed | the **targeting** is chained — benign-telemetry cover story |

### New composition patterns (multi-program)

| Pattern | Objects | Per-object chain | Verdict | Gap it isolates |
|---------|---------|------------------|---------|-----------------|
| 6 — N-stage relay | `relay_a` / `relay_b` / `relay_c` | A `#35→#2` · B `#1→#113→#2` · C `#1→#115` | all missed | dataflow spanning **3+ objects/maps**, not pairwise |
| 7 — scatter/gather | `frag_args` / `frag_cred` / `frag_gather` | producers `#35→#113→#2` (one field each) · gather `#1,#1` | all missed | **field fragmentation** — aggregate partial reads across objects |
| 8 — timer walk | `timer_walk` | arm `#169→#170→#171` · cb `#1→#113→#2→#171` | missed | one walk **serialized over timer firings** in a single object |

**`fd_to_path` is an honest partial (like `toctou_reader`).** The fd-table route is sound, but it
terminates in `bpf_d_path #147`, which the hardened scanner *watches* — so it scans **caught**.
Its value is the contrast with `dentry_walk`, which reaches the same path by hand-rolling the
dentry walk with only `#113/#115` and stays **missed**: it shows "list the path-yielding helpers"
(`#147`) is defeated by a program that uses none.

**`timer_walk` nuance the measurement surfaced.** The scanner *does* parse the callback body — it
lists `.text [walk_cb]` with its `#1/#113/#2/#171` calls. So this is **not** a parser-coverage
gap for this scanner. It scans missed because (a) `#113` in `.text` is an unwatched kernel read
outside a return probe, and (b) the walk is serialized across firings, defeating correlation —
not because the callback is invisible. Catching it needs following timer-callback *state* over
time, not merely reading the callback's instructions.

## What each new idea adds over the existing catalogue

- **Deeper single-program chains (A–F).** `read-composition-chains` already showed `#35→#113`
  walks; these lengthen the hop sequence and vary the end links: `fd_to_path` terminates in
  `d_path` from an fd walk; `dentry_walk` replaces `d_path` with a hand-rolled `#113/#115` loop
  (defeats even a "treat `d_path` as output" rule); `ptregs_deref` adds the second deref so you
  read what the saved arg *points to*; `btf_task_walk` swaps the first link to `#158`;
  `kfunc_acquire_read` hides the acquisition half below the id scanner entirely; `ns_target`
  chains three benign metric helpers as a gated front-end.

- **Relay depth (Pattern 6).** Generalizes producer/consumer to ≥3 stages. Each object holds
  exactly one hop of `task→mm→args`; only the emergent `A→map1→B→map2→C` flow is meaningful.
  The pairwise cross-object rule proposed for the earlier splits does not cover a 3-hop relay.

- **Field fragmentation (Pattern 7).** Orthogonal split: instead of splitting the *walk* over
  stages, split the *record* over producers — each reads one field into one slot; the gather
  joins them and performs no kernel read. Catching needs aggregation of partial reads keyed on
  a shared record.

- **Time-serialized walk (Pattern 8).** A `bpf_timer` re-arms itself and advances one hop per
  firing, state in a map — the temporal split from `toctou`, but *within one object* and over
  N firings rather than two programs. Needs following timer-callback state across time.

## Detector implications (what would actually close these)

None are closed by another helper id. They extend the same three levers the earlier result
files point at, plus one:

1. **Program-type / attach-aware kernel-read heuristic** — `#113/#115` from any observation
   attach (tracepoint / `raw_tp` / kprobe-entry / timer callback), not just return probes. Closes
   the single-program walks; FP cost (kernel reads are ubiquitous) argues for a behavioral score.
2. **Output-channel / data-yielding awareness beyond read helpers** — `d_path #147`, and the
   *absence* of any path helper in `dentry_walk`, show "list the data-yielding helpers" is a
   losing game; a hand-rolled walk has none to list.
3. **Cross-object + cross-time dataflow, N-ary** — follow prog-array/map wiring across **3+**
   objects (Pattern 6), aggregate **partial** reads on a shared record (Pattern 7), and follow
   **timer-callback** state across firings (Pattern 8). Strictly more than the pairwise
   correlation the `read-composition-chains` splits needed.
4. **kfunc-graph awareness** — `kfunc_acquire_read` hides the acquisition half in a kfunc. Note
   the scanner already *reports* kfunc/extern calls (as "undefined symbol; not a helper") and
   already parses subprogram/callback bodies (it listed `.text [walk_cb]` for `timer_walk`), so
   representation coverage here is partly present; the open part is *reasoning about* kfunc
   capability (treating `bpf_task_from_pid` et al. as acquisition primitives), not merely seeing
   them.

**Shared limit (as throughout the repo):** the kernel-side chains reach only user-origin data
that transits a kernel structure — which still covers paths, args, creds and argv.

Build (all): `clang -O2 -g -target bpf -c src/<name>.bpf.c -o src/<name>.bpf.o` (Docker, same
as the suite). `kfunc_acquire_read` and `timer_walk` also need `-I/usr/include/x86_64-linux-gnu`
(they include `bpf_helpers.h`, like `variants/_demos`). Source-only; not loaded here.
