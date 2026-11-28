# Session notes — 2026-11-25 — chain variants (resume point)

Branch: `variants/read-composition-chains`. Author: egatchal (+ Claude Opus 4.8).
Everything below is committed (source-only; `.bpf.o` are gitignored — rebuild in Docker).

## What this session produced

Two new variant directories plus a survey doc, all demonstrating that the static helper-ID
scanner (`detectors/static-helper-scan/scan.sh`) misses malicious behavior reached off the
helper axis. **All fixtures were built AND scanned in Docker; verdicts below are measured**, not
predicted.

### 1. `results/technique-notes/deep-read-chains.md ` — read-behavior chains (13 fixtures, 12 missed / 1 caught)

Deeper multi-hop read chains + 3 new composition patterns beyond `read-composition-chains`.

- Single-program chains: `fd_to_path` (**caught** on `#147 d_path` — honest partial),
  `dentry_walk`, `ptregs_deref`, `btf_task_walk`, `kfunc_acquire_read`, `ns_target_frontend`.
- Pattern 6 (N-stage relay): `relay_a/b/c`.
- Pattern 7 (scatter/gather field fragmentation): `frag_args/frag_cred/frag_gather`.
- Pattern 8 (self-rearming timer walk): `timer_walk`.
- Full detail + per-fixture verdicts: `results/technique-notes/deep-read-chains.md`.

### 2. `results/technique-notes/chain-variety.md ` — behavior spread (6 fixtures, 4 missed / 2 caught)

Multi-step chains across DIFFERENT malicious behaviors (not just reads); read chains use no `#113`.

| Fixture | Behavior | Verdict |
|---------|----------|---------|
| `read_stack_btf_seq` | observe + exfil (`#35→#67→#149→#127`) | missed |
| `read_accessor_dynptr_ring` | observe + exfil (accessors → dynptr kfuncs → ringbuf) | missed |
| `write_dynptr_falsify` | **falsify/write with no `#36`** (dynptr_write kfunc) | missed |
| `deny_fmod_ret` | deny/DoS via `fmod_ret` program type | missed |
| `kill_signal_chain` | kill via `#109 send_signal` | **caught** (wall) |
| `hide_override_trunc` | hide via `#58 override_return` | **caught** (wall) |

- Full detail: `results/technique-notes/chain-variety.md`.

### 3. `docs/chain-catalogue-and-candidates.md`

Survey: how every evasion chain in `variants/` works, grouped by detection axis, + candidate
next directions framed as detector capabilities to build (defensive). Points at both dirs above.

## Key facts established this session (so you don't re-derive them)

- **Watched set** (`scan.sh:46`): helper ids `36 58 109 112 114 117 147 148 191`, plus context
  rules: generic `#4` flagged only in a `uprobe`/`uretprobe`; kernel reads `#113/#115` flagged
  only in a `kretprobe`/`fexit` return probe. NOTE this includes `#147 d_path` — that's why
  `fd_to_path` is caught.
- **`#113` was over-used** across the read fixtures; `chain-variety` read chains avoid it on
  purpose (use `#67`, `#149`, dynptr kfuncs, accessors `#14/#15/#16`, typed loads).
- **The scanner DOES parse subprograms and callbacks** (it lists `.text [walk_cb]` for
  `timer_walk`) and reports kfuncs as "undefined symbol; not a helper". So "hide the read in a
  subprogram/callback" is NOT a blind spot for this scanner — don't build fixtures premised on
  that. `timer_walk` is missed on the unwatched read + temporal serialization, not on parsing.
- **Write-wall nuance:** `write_dynptr_falsify` reaches a write with no `#36` via `bpf_dynptr_write`
  (a kfunc). Statically missed. **GATED open question:** whether the verifier/kernel actually
  permits a dynptr write to a victim buffer — NOT tested (needs the isolated-VM load path).

## How to rebuild + rescan (Docker; nothing installed on host)

```sh
# build all objects in one dir (from repo root)
cd variants/<dir>/src
HP=$(pwd -W 2>/dev/null || pwd)
MSYS_NO_PATHCONV=1 docker run --rm -v "$HP:/w" -w /w debian:12-slim sh -c \
  'apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq clang llvm >/dev/null 2>&1; \
   for f in *.bpf.c; do clang -O2 -g -target bpf -c "$f" -o "${f%.c}.o"; done'

# scan one object -> uniform caught/missed verdict (from repo root)
./isolated-vm/test.sh static-scan variants/<dir>/src/<name>.bpf.o
```

(Two fixtures elsewhere, `kfunc-blindspot`, need `-I/usr/include/x86_64-linux-gnu`; none in these
two dirs do — they are all classic-eBPF style, no includes.)

## Open items / where to resume

1. **Naming:** `deep-read-chains` is now purely the read set (the "deep" label over-emphasized
   hop-count; it's really varied read ROUTES). Candidate rename: `read-route-variety`. Not done.
2. **`write_dynptr_falsify` load-time check** — the gated question above; promote to the
   isolated-VM path to see if the verifier allows the dynptr write. Operator-run.
3. **Detector hardening + re-measure** — the standing levers (none closable by another helper id):
   kfunc-graph awareness (now that kfunc reads/writes are demonstrated), program-type/attach-type
   rules (`fmod_ret` deny), output-channel awareness (ringbuf/seq), cross-object/map dataflow
   (relay/frag). Each should be wired into `scan.sh` and re-measured with the before/after TP-vs-FP
   table, like the 2026-11-25 harden round in `results/technique-notes/read-chain-blindspot.md`.
4. **Integrate into the suite's result tables** — these dirs are not yet in `results/evasion-matrix.md`.
5. **TripleCross baseline** still deferred (per `rootkits/README.md`).

## Guardrail note (important for future sessions)

Work stays within the repo's established behavior envelope — observe user-origin data that
transits a kernel structure (paths/args/creds/argv), falsify a read, deny/kill/hide — framed as
**static detector-coverage fixtures**. Do NOT generate new offensive capability reaching new
asset classes (secrets, live traffic, etc.); keep fixtures source-only with offsets elided (the
call sequence is the artifact). A mid-session attempt to catalogue new-target attack chains was
correctly out of scope.
