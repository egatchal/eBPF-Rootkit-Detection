# read-composition-chains — result

Follow-on to `read-chain-blindspot`. Those samples closed the single-program read evasions in
`scan.sh` (flat sibling ids + two attach-point rules). These show **composition chains** that
reach the same behavior (observe a process's user-origin data) while defeating detection axes
`scan.sh` does not model — so they scan `missed` **after** that fix. Each is grouped by the
composition pattern and the detection axis it beats.

## Verdicts (2026-11-25, `./isolated-vm/test.sh static-scan`, hardened detector)

| Fixture | Pattern | Helpers seen | Verdict | Axis it defeats |
|---------|---------|--------------|---------|-----------------|
| `mmap_exfil` | 1 — exfil w/o exfil helper | `#14`, `#2` | missed | exfil-helper detection (no ringbuf/perf) |
| `map_producer` | 1 — producer/consumer split | `#14`, `#2` | missed | per-program correlation |
| `map_consumer` | 1 — producer/consumer split | `#1` | missed | per-program correlation |
| `cred_walk` | 2 — deep kernel walk | `#35`, `#113`×4 | missed | **attach-point rule** (uses `raw_tracepoint`, not kret/fexit); reaches creds/argv |
| `task_pt_regs_read` | 3 — register-frame capture | `#35`, `#175`, `#113` | missed | attach-point rule (`kprobe` entry); `#175` unflagged |
| `iter_seq` | 4 — iterator + seq output | `#127` | missed | read-helper **and** exfil-helper at once |
| `toctou_record` | 5 — temporal split (half 1) | `#2` | missed | correlation (records pointer, no read) |
| `toctou_reader` | 5 — temporal split (half 2) | `#1`, `#148` | **caught** | — (`#148` still flat-flagged) |

## What each pattern shows

- **Pattern 1 (map-staged).** Data moves through a shared map. `mmap_exfil` publishes into an
  array map userspace mmaps — no exfil helper to flag. `map_producer`/`map_consumer` split the
  read-and-act across two unrelated objects; only the emergent `producer -> map -> consumer`
  dataflow is meaningful. Catching needs cross-object **map dataflow** analysis.

- **Pattern 2 (deep kernel walk).** `cred_walk` does the kernel-copy read from a
  `raw_tracepoint`, so the return-probe rule (`#113/#115` in `kretprobe`/`fexit`) never fires —
  and it reaches **credentials/argv**, higher value than a pathname. Key finding: the
  attach-point rule is narrow; move the same walk to an entry/tracepoint attach and it is open.

- **Pattern 3 (register frame).** `task_pt_regs #175` yields the saved registers holding the
  syscall's pointer args; `#113` pulls the arg from the frame. Both steps are unflagged in a
  `kprobe`.

- **Pattern 4 (iterator + seq).** `iter_seq` reads via direct typed loads (no read helper) and
  emits via `seq_write #127` (no exfil helper) — defeats **both** axes `scan.sh` keys on in a
  single program. The most complete static blind spot here.

- **Pattern 5 (temporal split).** `toctou_record` stashes the pointer; `toctou_reader` reads it
  later from a sleepable worker. Honest result: the split defeats **temporal correlation**
  (no single program reads-and-acts at one time) but **not** the flat helper rule — the reader
  still calls `#148` and is caught. Contrast `cred_walk`, which avoids every flagged primitive.

## Detector implication (what would actually close these)

None of these are reachable by adding another helper id. They need analysis at axes the current
scanner lacks:

1. **Cross-object + map dataflow** — scan all programs a loader installs together, and track
   values through maps (Patterns 1 and 5). Overlaps the `tail_call`-split gap from
   `read-chain-blindspot`.
2. **Context-aware kernel-read heuristic beyond return probes** — the `#113/#115` rule should
   consider entry/tracepoint/`raw_tp`/`iter` attaches too, which raises benign false positives
   (kernel reads are ubiquitous) — so it likely belongs in a load-time/behavioral view, not a
   flat static rule (Patterns 2 and 3).
3. **Output-channel awareness** — treat `seq_write`/map-as-channel as exfil surfaces, not just
   ringbuf/perf (Pattern 4), again with a false-positive cost that argues for behavioral scoring.

Shared limit (as in `read-chain-blindspot`): the kernel-side chains reach only user-origin data
that transits a kernel structure — which still covers creds, argv, paths and syscall args.

Build (all): `clang -O2 -g -target bpf -c src/<name>.bpf.c -o src/<name>.bpf.o` (Docker, same as the suite).
