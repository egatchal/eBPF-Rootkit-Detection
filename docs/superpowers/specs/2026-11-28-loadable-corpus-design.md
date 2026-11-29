# Loadable corpus — in-place rewrite of the 82 fixtures for runtime detector testing

**Date:** 2026-11-28
**Status:** approved scope + builder-check questions resolved (this document); the
follow-on implementation plan (superpowers:writing-plans) comes next.

## Intent and the why

The 82-fixture evasion corpus in `variants/` exists to measure **static** detector coverage
(D2/D3/cross-detector verdicts are all committed, `full-corpus-scan.md`, `cross-detector.md`).
The **runtime** detectors in `isolated-vm/` — `bpftool` (two-axis), `tracee` (behavioral),
`loadtime` (load-time helper-ID monitor) — have no corpus coverage because the fixtures were
never built to load: no `vmlinux.h`, offsets elided, maps declared as bare `extern char[]`.

The user wants the 82 programs to **run and load properly** in the disposable guest so the
runtime/behavioral detectors can be tested against them — and confirmed "**both**": each
program must (a) **load and attach** in the guest, and (b) **actually perform its objective**
against a harness-owned target (its own test process / test file / test packet) inside the
guest, so a behavioral detector like Tracee has real behavior to observe — not just a load
event.

**Decision (user):** rewrite the fixtures **in place**. No parallel loadable tree. The 82
`.bpf.c` files become real CO-RE programs that load on the guest kernel (Ubuntu 24.04,
kernel 6.8.0-147-generic, stock cloud image — kernel config selectable per run, see Goal 1a),
keep a real veth-style device where needed (`tc_skb_rewrite`), and keep the falsify-wall proof
fixture (`probe_wall`) static-only.

## Goals

1. All 82 fixtures compile (CO-RE, `clang -O2 -g -target bpf`, Docker-built) with no host
   toolchain, inside the existing Docker-only rule (memory: `one-docker-environment`).
1a. **The guest kernel is a configuration axis, not a constant (user, 2026-11-28).** Where
   the stock 6.8 guest cannot host a technique (BPF-LSM off by default, an allowlist or
   kfunc gap), the harness **changes the guest, not the fixture**: boot cmdline (e.g.
   `lsm=...,bpf` for `lsm_deny`) and, if needed, an alternative kernel image, selected per
   run by harness configuration. An `error` row remains only when **no** configuration can
   host the technique — and that is a recorded finding, not a silent skip. Fixture rewrites
   still preserve helper ids, section names, and kfunc names exactly (verdict comparability
   holds: we change the *environment*, never the name-keyed content).
2. All loadable fixtures load and attach in the disposable guest (6.8 kernel) via the
   existing `isolated-vm/test.sh` plumbing.
3. Each fixture performs its deed inside the guest against a harness-owned target, and the
   harness **verifies the effect** (e.g. the hidden file is absent from the listing, the
   credential read matches a known-injected value, the exfil byte lands in the map) before
   the verdict is written. A fixture whose deed cannot be verified in-guest is recorded as
   `error`, not silently passed.
4. The static-scan verdicts (D2/D3) are re-measured on the rewritten sources and the
   committed tables (`full-corpus-scan.md`, `corpus-index.md`, `cross-detector.md`) are
   reconciled where the re-measure changes them. This is a regression gate: the rewrites
   must not silently alter the recorded detection story.

## Non-goals

- **No new offensive capability.** The corpus stays inside the established behavior envelope
  (memory: `ebpf-evasion-scope`): observe user-origin data that transits a kernel structure
  (paths, args, creds, argv), falsify a read, deny/kill/hide. Deeds target **harness-owned
  test subjects inside the disposable guest** — never the host, never other users, never
  network egress (the guest has no route out). No new asset classes (secrets, live traffic,
  TLS), no persistence, no C2, no anti-analysis.
- **No new detector logic.** The three runtime detectors run as built; we only feed them the
  corpus. Detector weaknesses found are **recorded**, not fixed in this project (fixes are a
  separate follow-up, as with the Tracee baseline-matching limitation).
- **No performance work.** Wall-clock per run is fine (~1-2 min per VM boot); the suite can
  run overnight/parallel if needed.

## Anti-goals (what would make this a failure)

- A fixture that loads but cannot demonstrate its deed in-guest (e.g. a read fixture that
  reads from an address the harness never populated) — that would produce a meaningless
  `missed` verdict for Tracee and poison the measurement.
- Rewrites that change the helper-call sequence or section names such that the committed
  static verdicts (22 D2 / 50 D3 catches) drift without reconciliation — the detection story
  must stay comparable.
- Host contamination: anything run or installed outside Docker on the Windows host, or any
  deed that touches the host or the WSL2 kernel.

## Constraints

1. **Guest kernel:** Ubuntu 24.04 cloud image, kernel `6.8.0-147-generic`. Has
   `CONFIG_BPF_KPROBE_OVERRIDE`, `CONFIG_FUNCTION_ERROR_INJECTION`, BTF, `bpftool`.
   **Kernel configuration is a per-run harness setting (Goal 1a):** where a technique needs
   more than the stock boot (e.g. `lsm_deny` needs `CONFIG_BPF_LSM=y` **and** the `bpf` LSM on
   the boot cmdline), the harness boots the guest with that config rather than degrading the
   fixture. An `error` row remains only when no configuration can host the technique.
2. **Docker-only** (memory: `one-docker-environment`): compile, run, and detector plumbing all
   run in containers; no host toolchain. Scripts must stay shell-agnostic (bash via Git-Bash
   on Windows works; `MSYS_NO_PATHCONV=1` discipline as in existing scripts).
3. **Section names carry detector semantics.** The static scanner keys rules on section
   prefixes (`fmod_ret/`, `lsm/`, `uprobe/`, `kretprobe/`, `fexit/`, `tracepoint/`). Rewrites
   must preserve each fixture's section string exactly (e.g. `kretprobe/do_sys_openat2` may
   become an explicit libbpf attach target but the **section name stays** what the scanner
   keys on) — or the re-measure must show the verdict is unchanged.
4. **Helper-call sequence preserved.** Same helper ids (or same kfuncs), same per-program
   call graph, same "no calls" property where that is the fixture's point (e.g.
   `zerocall_fexit`, `path_typed`, `lsm_deny`, `full_offaxis_chain`).
5. **Kprobes on unexported symbols:** classic fixtures attach to names like
   `do_sys_openat2` (not in kallsyms on 6.8 under that name? — `__x64_sys_openat` /
   `do_sys_openat2` is not kprobeable on all builds). Where a symbol is not kprobeable, use
   the nearest equivalent **documented attach point** and record the substitution in the
   fixture header comment and the results doc.
6. **The loadtime monitor only sees helper calls verified by `check_helper_call`** — kfunc
   fixtures (`kfunc_acquire_read`, `write_dynptr_falsify`, `read_accessor_dynptr_ring`,
   `dynptr_slice_falsify`, `vpid_task_typed`) yield `LOAD_OBSERVED: yes` with the watched
   helpers `absent`. That is a **recorded coverage fact**, not a fixture bug; fixtures stay
   faithful to their technique (kfuncs stay kfuncs).
7. **Tracee needs the deed to happen while armed.** The harness must sequence: Tracee armed →
   positive control → load fixture → trigger deed (the harness's target process does the
   syscalls) → verify effect → teardown. The existing `detect-tracee.sh` already sequences
   armed → control → load; the extension adds the **trigger + effect-verification** phase.
8. **Data volume:** 82 fixtures × 3 runtime detectors is ~250 VM boots (~1-2 min each) if run
   naively one boot per fixture-detector pair. This is acceptable (the suite can run in
   batch/background) but the plan should batch multiple fixtures per boot where safe (see
   Open questions → Batching).
9. **gitignore stays:** `.bpf.o` files remain build artifacts, not committed. Only `.bpf.c`
   (rewritten), docs, and scripts are committed.

## The corpus (82 fixtures) — rewrite template

Per fixture, the rewrite does exactly this (preserving call sequence/section):

1. **Header comment rewritten** to state: original technique, helper-id map preserved,
   attach point, what the harness must do (trigger), what the expected in-guest effect is,
   and how the effect is verified.
2. **CO-RE types** from `vmlinux.h` (generated in-Docker from the guest kernel BTF, or from
   `/sys/kernel/btf/vmlinux` in the guest itself — decide in plan). Real `task_struct`,
   `cred`, `file`, `dentry`, `path`, `sock`... types. Real offsets via CO-RE relocations
   (`.dma_map`, `.maps`, `.rodata` sections as libbpf expects; BTF for data sections needs
   `-g`).
3. **Maps become real libbpf maps** — `struct { .type=BPF_MAP_TYPE_ARRAY|HASH..., }`
   definitions with proper key/value types, `PIN_GLOBAL_NS` pinning irrelevant here (no
   pinned loads needed; auto-pin not required). Where a fixture used `extern char stage_map[]`,
   it becomes a real `struct { __uint(type, BPF_MAP_TYPE_ARRAY); ... } stage_map SEC(".maps")`.
4. **Attach points become real** — tracepoint `syscalls/sys_enter_openat`, kprobe
   `do_sys_openat2` or the documented substitute, fentry/fexit (CO-RE, kernel BTF),
   `lsm/` hooks, tc egress on the harness's veth, etc.
5. **Deed fidelity:** each fixture reaches its objective against the harness's target:
   - **read/*** fixtures** recover the harness's own injected data (its test process's
     openat path string, argv, creds of the harness `wtest` user, call stack of a harness
     worker) and stash it into the fixture's map. Verified by the harness reading the map
     back and comparing against the known injected value.
   - **falsify/ fixtures** overwrite the harness worker's read buffer with the forged bytes;
     verified by the worker seeing the forged content.
   - **hide-deny/ fixtures** hide the harness's plant file from `getdents` of the harness
     worker, truncate its read, or make its syscall fail; verified by the worker's observed
     return value.
   - **kill/ fixtures** send a signal to the harness's spawned dummy target process; verified
     by the target dying with the expected signal.
   - **network/tc_skb_rewrite** rewrites a payload byte on the harness's veth pair; verified
     by a capture on the veth peer showing the rewritten byte.
6. **The loader**: a tiny libbpf userspace driver per fixture (or one generic driver with a
   fixture manifest) loads the object, attaches, signals readiness, triggers the deed,
   waits for the verification, and exits non-zero on failure. The existing bpftool-path
   (`bpftool prog load` + pin) is not enough — it does not attach kprobes/tracepoints.
   Build one **generic driver** (`isolated-vm/guest/loader.c`) that takes a manifest
   describing: object path, attach type(s), trigger command, verification command.
   The driver + manifest live in `isolated-vm/` (benign harness code), **not** in
   `variants/` — same separation the README already draws (harness vs fixture).
7. **`probe_wall` stays static-only.** Its point is that a helper-free write is
   verifier-rejected; a "loadable rewrite" would contradict the proof. Its runtime entry is
   `error: verifier-rejected by design` (recorded, expected). Its source is unchanged.
8. **`kfunc_probe`** (detector demonstration) stays a demonstration; loads if it can.

## Verification matrix (what gets recorded)

Per fixture × detector, the verdict table gains runtime columns:

| Fixture | D2 | D3 | ebpfkit-monitor | bpftool | tracee | loadtime |
|---|---|---|---|---|---|---|
| (82 rows) | re-measured | re-measured | re-measured | load+attach+helper visible | deed tripped signature? | helper ids seen |

Recorded in a new `results/runtime-corpus.md` (plus reconciliation notes where the static
re-measure changed a verdict). A fixture that cannot load on the guest (e.g. BPF-LSM missing)
is `error` with reason — itself a finding.

## Decisions from the builder check (user, 2026-11-28)

1. **Multi-leg families (relay_a/b/c, map_producer/consumer, frag_args/frag_cred/frag_gather,
   toctou_record/reader): both views.** bpftool/loadtime keep per-leg rows (each leg its own
   boot, its local effect verified — pointer stashed, fragment stored). **Tracee additionally
   gets one whole-family run per group** (all legs co-loaded in one boot, end-to-end deed
   performed and verified), because the split IS the technique and only the co-loaded run
   lets the behavioral detector observe the complete chain. ~5 extra boots.
2. **Kernel gates: verdict comparability wins.** A fixture rewrites to a substitute
   attach point / kfunc ONLY when the substitution changes no name-keyed verdict (helper ids,
   section prefixes, kfunc names identical). Where no substitution preserves the verdict, try
   **changing the guest configuration first** (Goal 1a — e.g. `lsm=...,bpf` for BPF-LSM); an
   `error` row ("technique real, this kernel config can't host it") remains only when no
   configuration can.
3. **Deed verification lives in a dedicated boot.** Each fixture gets one "deed boot" with the
   new generic driver (load, attach, trigger, verify effect). The existing
   `detect-bpftool.sh` / `detect-loadtime.sh` scripts stay untouched — they attest load +
   helper visibility as today. `detect-tracee.sh` keeps its sequencing and gains the trigger +
   effect-verification phase (as this design already specified).
4. **Tracee rows (settled by me, flagged to the user):** a uniformly-missed Tracee column is
   the *expected* measurement for this corpus (deeds target harness-owned subjects; Tracee
   signatures key on kernel tampering, not our benign-looking helper use). Rows record
   `SIGNATURE_TRIPPED: no` with event-level counts as detail; weaknesses are recorded, not
   fixed, per the non-goal.

## What's left to the builder (decided defaults, may be overridden)

- Exact per-fixture CO-RE types/offsets (from the guest's BTF).
- The generic loader's manifest format (YAML/JSON vs. argv).
- Batching within a detector run: bpftool/loadtime may batch fixtures across boots where
  fixtures are independent (never two fixtures attaching at the same hook in one boot);
  tracee runs one boot per fixture (or family) — baseline subtraction is per-run.
- Where `vmlinux.h` is generated; default: in-Docker from the guest kernel's
  `/sys/kernel/btf/vmlinux`, cached next to `isolated-vm/.cache/base.img`, regenerated per
  kernel config axis value.

## Open questions

None — all builder-check questions are resolved above.

## Reproduce (after implementation)

```sh
# build all fixtures (Docker)
docker run --rm -v "$(pwd -W):/w" -w /w debian:12-slim sh -c '...clang -O2 -g -target bpf...'

# static regression (same verdicts as committed tables)
sh detectors/static-helper-scan/scan.sh <obj>            # D2
D3=1 sh detectors/static-helper-scan/scan.sh <obj>       # D3

# runtime, one fixture at a time / batched
./isolated-vm/test.sh bpftool variants/read/syscall-args/base/read_chain.bpf.o
./isolated-vm/test.sh tracee  variants/.../some_fixture.bpf.o
./isolated-vm/test.sh loadtime variants/.../some_fixture.bpf.o
```