# Loadable Corpus Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rewrite the 82 `variants/` fixtures in place into loadable CO-RE programs that load, attach, and perform their deed against a harness-owned target inside the disposable guest, so the three runtime detectors (`bpftool`, `tracee`, `loadtime`) can be measured against the corpus.

**Architecture:** Harness-first: a generic libbpf deed-driver (manifest-driven, in `isolated-vm/`) loads and attaches any fixture, runs a trigger script against a harness target, and verifies the effect — existing detector scripts stay untouched. Kernel configuration (boot cmdline) becomes a per-run setting so the guest can host every technique (BPF-LSM etc.). Fixture rewrites preserve helper ids, section names, and kfunc names exactly; the static re-measure gates the committed verdicts.

**Tech Stack:** C (libbpf, CO-RE), clang `-target bpf` (Docker-built), bash harness (`run-vm.sh`/`vm-inner.sh`, QEMU/KVM), Tracee v0.23.2, bpftool, Python for the corpus driver/build script.

**Spec:** `docs/superpowers/specs/2026-11-28-loadable-corpus-design.md`

## Global Constraints

- Docker-only: no host toolchain; compile/run/build all in containers (memory: `one-docker-environment`). Scripts stay shell-agnostic; `MSYS_NO_PATHCONV=1` discipline in every docker command.
- Guest = Ubuntu 24.04 cloud image, kernel `6.8.0-147-generic`, disposable qcow2 overlay, `-nic user,restrict=on`, no route out; each run's guest is discarded.
- Fixture rewrites preserve, exactly: helper ids, per-program call graph, section names (`kretprobe/…`, `tracepoint/…`, `fmod_ret/…`, `lsm/…`, `uprobe/…`, `fexit/…`), kfunc names, and the "(no calls)" property where it is the fixture's point.
- Deeds target only harness-owned subjects inside the guest; no new asset classes; no host/WSL2 contact; no new offensive capability (memory: `ebpf-evasion-scope`).
- `probe_wall` stays static-only (verifier rejection is its proof); `kfunc_probe` stays a demonstration.
- An `error` row (technique real, no kernel config can host it) is a recorded finding, never a silent skip.
- `*.bpf.o` stays gitignored; commit only `.bpf.c`, scripts, docs.
- Detector logic is not modified: `detect-bpftool.sh`, `detect-loadtime.sh`, `loadtime/*` untouched; `detect-tracee.sh` gains only the trigger+verify phase (spec non-goal, decision 3).
- Verdict comparability wins over loadability (spec: Decisions from the builder check §2); when the stock boot can't host a technique, change the guest config, never the name-keyed fixture content.
- Commit message attribution lines per repo convention (`Co-Authored-By: Claude Code <noreply@anthropic.com>`).

## Review Focus

Input classes / failure modes the spec implies but no task's happy-path test exercises — most likely first. Each line's test is pinned to its owning task.

1. **A rewrite that drifts a name-keyed verdict.** A helper id, section prefix, or kfunc name changed by the CO-RE rewrite silently invalidates the committed 22/50 counts. Test: Task 1's `verify-static-equal.py` gate (old-vs-new source verdicts must be identical for all 82).
2. **A fixture whose deed can't fire in-guest** (trigger races, kprobe symbol gone, map lookup empty) — produces a meaningless "clean" verdict. Tests: every Task 4–10 driver run ends `DEED_VERIFIED: yes` or exits non-zero with reason (each fixture's step runs its driver and expects the marker line).
3. **Two same-hook fixtures in one boot** (batching rule) — second load detaches/EBUSIES or events cross-contaminate. Test: Task 2's driver manifest test includes a two-program same-hook manifest and asserts the batch runner refuses it.
4. **Tracee misses a trip because its baseline subtraction ate it** (per-run baseline captured after load) — masked detection. Test: Task 11's positive control — the `kernel_module_loading` module load must land in the capture window and trip; run must fail otherwise (existing `detect-tracee.sh` behavior, re-asserted by the tracee matrix runner).
5. **Kernel-config axis silently not applied** (`lsm=...,bpf` dropped, guest boots without BPF-LSM) — `lsm_deny` records `error` instead of loading. Test: Task 3's kernel-config smoke run asserts the config line appears in `/proc/cmdline` inside the guest.

---

### Task 1: BTF/vmlinux snapshot + static-verdict regression gate

**Files:**
- Create: `isolated-vm/build/vmlinux-local.h` (Docker-generated snapshot, committed)
- Create: `isolated-vm/build/gen-vmlinux.sh`
- Create: `isolated-vm/build/build-all.sh`
- Create: `detectors/static-helper-scan/verify-static-equal.py`
- Test: `detectors/static-helper-scan/tests/test_verify_static_equal.py`

**Interfaces:**
- Produces: `vmlinux-local.h` (headers included by all 82 fixtures as `#include "vmlinux-local.h"`), generated for kernel `6.8.0-147-generic`; a snapshot committed for reproducibility, regenerable via `gen-vmlinux.sh`.
- Produces: `build-all.sh` — builds every `variants/**/*.bpf.c` to `*.bpf.o` in Docker (`clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<dir-with-vmlinux-local.h>`), exit non-zero on any compile failure, printing per-fixture pass/fail lines `BUILD ok|fail <fixture-path>`.
- Produces: `verify-static-equal.py` — given the pre-rewrite verdict table (old `.bpf.o` corpus) and the post-rewrite one, compares per-fixture D2/D3 verdicts (exit 0 = identical for all 82; exit 1 = drift, printing each drifted fixture and rule).

- [ ] **Step 1: Write the failing test for `verify-static-equal.py`**

```python
# tests/test_verify_static_equal.py
def test_identical_tables_pass():
    assert run(["verify-static-equal.py", "old.tsv", "new.tsv"]).returncode == 0

def test_one_drifted_verdict_fails_and_names_it():
    r = run(["verify-static-equal.py", "old.tsv", "new.tsv"])  # new.tsv flips read_k116 D3 missed->caught
    assert r.returncode == 1
    assert "read_k116" in r.stdout and "D3" in r.stdout
```

TSV schema (one line per fixture): `<fixture>\tD2=<caught|missed>\tD3=<caught|missed>`.

- [ ] **Step 2: Run test to verify it fails** — `python tests/test_verify_static_equal.py`; expected: module not found / assertions fail.
- [ ] **Step 3: Implement `verify-static-equal.py`** — argparse two TSVs; dict compare; print drifts; exit codes as above.
- [ ] **Step 4: Run test to verify it passes.**
- [ ] **Step 5: Snapshot the pre-rewrite verdicts** — build the current corpus (`build-all.sh`), scan each object D2 and D3 (`scan.sh`, `D3=1 scan.sh`), write `results/static-verdicts-pre-rewrite.tsv` (committed).
- [ ] **Step 6: Write `gen-vmlinux.sh`** — Docker-run: boot the disposable guest once via existing `run-vm.sh` with a guest script that copies `/sys/kernel/btf/vmlinux` to `/var/tmp/out/`; then in another container, `bpftool btf dump file <snapshot> format c > vmlinux-local.h` (bpftool from Ubuntu 24.04 apt). Commit the snapshot next to the script. Guard: header must contain `struct task_struct` and `struct cred`.
- [ ] **Step 7: Run `gen-vmlinux.sh`** — expect `vmlinux-local.h` regenerated with both structs; verify the two grep guards.
- [ ] **Step 8: Commit**

```bash
git add isolated-vm/build/ detectors/static-helper-scan/verify-static-equal.py detectors/static-helper-scan/tests/ results/static-verdicts-pre-rewrite.tsv
git commit -m "feat: vmlinux snapshot + build-all + static-verdict regression gate (loadable corpus prep)"
```

### Task 2: Generic deed-driver (`deed-driver.c`) + manifest

**Files:**
- Create: `isolated-vm/deed/deed-driver.c`
- Create: `isolated-vm/deed/manifest.schema.json`
- Create: `isolated-vm/deed/manifests/` (one YAML per fixture family, 26+ manifests; content grows in Tasks 4–10)
- Create: `isolated-vm/deed/Makefile` (builds `deed-driver` statically in Docker)
- Modify: `isolated-vm/Dockerfile` (add `deed/` build stage → `/opt/deed`)
- Test: `isolated-vm/deed/tests/test_driver_manifest.py`

**Interfaces:**
- Produces: `deed-driver <manifest.yaml> [--max-attach-ms 5000]` — argv: manifest path. Loads all objects listed in the manifest, attaches each program per its attach spec, runs the trigger command, then the verify command; prints `DEED_VERIFIED: yes` (exit 0) or `DEED_FAILED: <reason>` (exit 4) or `DEED_DRIVER_ERROR: <reason>` (exit 2, load/attach failure).
- Manifest fields (JSON-schema-validated): `objects: [{path, attach: [{type: kprobe|kretprobe|tracepoint|raw_tp|fentry|fexit|lsm|tc, symbol/category, tc_dev?, tc_hook?}], }]`, `trigger: {cmd}` (shell, run as root in-guest), `verify: {cmd}` (shell; stdout must contain `DEED_OK`), `env: {kv}`.
- The driver ships on the data ISO (`DETDATA`) beside the fixture objects; it is **harness code** (benign), objects are fixtures.
- Batch rule: two programs with the same `(type, symbol/category)` attach in one manifest is a manifest-validation error, exit 2.

- [ ] **Step 1: Write the failing test** — `test_driver_manifest.py`: two manifests, one valid (`manifests/syscall-args_read_chain.yaml`), one same-hook (`manifests/invalid-same-hook.yaml`) — driver must accept the first and reject the second with the batch-rule error. Runs the real driver binary in a Docker container (libbpf present) against a trivially loadable object (Task 3's smoke fixture), expects `DEED_VERIFIED: yes` and the rejection exit 2 respectively.
- [ ] **Step 2: Run to verify it fails** (no driver yet).
- [ ] **Step 3: Implement `deed-driver.c`** — libbpf skeleton: `bpf_object__open_file` per object; attach per type via `bpf_program__attach_kprobe` / `bpf_program__attach_kprobe_opts(retprobe=true)` / `attach_tracepoint` / `attach_lsm` / `attach_lsm_ptr`… (kernel 6.8: `bpf_program__attach_lsm` for `lsm/` sections, tc via `libbpf_set_ifindex` + attach). Trigger and verify via `popen`; parse manifest with a vendored minimal YAML-subset parser or `json-c` (decide: JSON manifest, extension `.manifest.json` — simplest: libbpf ships no YAML; use JSON + `json-c`). **Correction from schema above: manifests are JSON.** `verify.cmd` output must contain `DEED_OK`.
- [ ] **Step 4: Run tests to verify they pass.**
- [ ] **Step 5: Commit** — `feat: deed-driver + manifest schema (loadable corpus)`.

### Task 3: Harness wiring — kernel-config axis, driver shipping, smoke fixture

**Files:**
- Modify: `isolated-vm/vm-inner.sh` (extra cmdline via `KERNEL_CMDLINE` env → `-append`)
- Modify: `isolated-vm/run-vm.sh` (pass `KERNEL_CMDLINE` through to `vm-inner.sh` env; pass `WITH_DEED=1` → data ISO gains `/opt/deed`)
- Create: `isolated-vm/guest/deed-smoke.sh` (in-guest: kernel-config assert + driver smoke run)
- Create: `isolated-vm/deed/manifests/smoke.yaml`
- Test: one boot: `KERNEL_CMDLINE="lsm=...,bpf" ./isolated-vm/demo.sh --deed-smoke` (new mode in `demo.sh`)

**Interfaces:**
- Produces: `run-vm.sh`/`vm-inner.sh` support `KERNEL_CMDLINE` (string, appended to qemu `-append`, default none) and `WITH_DEED=1` (data ISO includes `/opt/deed`, guest scripts find `deed-driver` + `libbpf` where needed).
- Produces: `demo.sh --deed-smoke` mode → boots guest, asserts `/proc/cmdline` contains the injected `lsm=...,bpf`, runs `deed-driver manifests/smoke.yaml` on a trivial loadable fixture, expects `DEED_VERIFIED: yes`, writes `.cache/deed-smoke-out/out/smoke-verdict.txt`.
- Produces: `variants/_demos/smoke_load.bpf.c` — trivial loadable tracepoint program (committed).

- [ ] **Step 1: Write the smoke fixture** `smoke_load.bpf.c` (tracepoint `syscalls/sys_enter_openat`, one `bpf_get_current_pid_tgid` call (#14), one array map `smoke_map`).
- [ ] **Step 2: Wire `KERNEL_CMDLINE`** through run-vm.sh → vm-inner.sh → qemu `-append`; keep `restrict=on` nic.
- [ ] **Step 3: Wire `WITH_DEED=1`** into vm-inner.sh data-ISO staging (copy `/opt/deed` → `/data/deed`, like Tracee/loadtime).
- [ ] **Step 4: Add `demo.sh --deed-smoke`** — as the Interfaces block describes; guest script asserts cmdline, mounts bpf, runs the driver, tees the verdict.
- [ ] **Step 5: Run the smoke boot** — `KERNEL_CMDLINE="lsm=apparmor,integrity,bpf" ./isolated-vm/demo.sh --deed-smoke`; expected: `SMOKE_OK`-style output ending `DEED_VERIFIED: yes`, verdict file present. (This is also Review Focus test #5: cmdline assert.)
- [ ] **Step 6: Commit** — `feat: kernel-config axis + deed smoke (loadable corpus)`.

### Task 4: READ fixtures — syscall-args family (11 fixtures)

**Files:**
- Modify: all 11 `.bpf.c` under `variants/read/syscall-args/{base,variants}/` (in-place rewrite)
- Create: `isolated-vm/deed/manifests/read-syscall-args/*.manifest.json` (one per fixture; relay trio gets per-leg manifests + `relay-abc.family.manifest.json`)
- Create: `isolated-vm/deed/triggers/read-syscall-args.sh` (harness worker: runs `openat` on a plant file)
- Test: per-fixture driver run via `test.sh`-style invocation (Task 2 driver + Task 3 wiring)

**Interfaces:**
- Consumes: `vmlinux-local.h` (Task 1), `deed-driver` + manifest schema (Task 2), `KERNEL_CMDLINE`/`WITH_DEED` (Task 3).
- Produces: rewritten fixtures, each keeping its committed helper id set and section name; family trigger + verify scripts under `isolated-vm/deed/triggers/` — `read-syscall-args.sh` opens `/var/tmp/plant.txt` (content `PLANT-PATH-CANARY`), the verify command reads the fixture's exfil map back (`bpftool map dump` or driver-side map read) and greps for the canary.

- [ ] **Step 1: Rewrite each fixture** to CO-RE per the design's per-fixture template: real types from `vmlinux-local.h`, real libbpf map (`.maps` section), preserved helper ids/section names; kprobe on `do_sys_openat2` where the symbol is kprobeable on 6.8 (verify in-guest; else use the documented substitute `__x64_sys_openat`/fentry substitute and record in header + results doc). `relay_a/b/c`: per-leg manifests verify local effect (pointer present in map / fragment stored); `relay-abc.family.manifest.json` loads all three, trigger runs openat, verify greps the assembled path from `relay_c`'s output map. `tailcall_dispatch`+`payload`: two objects, prog-array map, dispatcher manifest; `toctou_record/reader` similar split; `loop_cb_typed_read` uses `bpf_loop` (kernel 6.8 has it).
- [ ] **Step 2: Build all 11** — `build-all.sh` filtered to this family; expect all `BUILD ok`.
- [ ] **Step 3: Static regression on this family** — `verify-static-equal.py` (old vs new TSV rows for these 11); expect exit 0. (Review Focus #1.)
- [ ] **Step 4: Per-fixture deed runs** — each fixture's driver run ends `DEED_VERIFIED: yes`; relay family run too. Any `DEED_FAILED`/`DEED_DRIVER_ERROR` → fix before proceeding (Review Focus #2).
- [ ] **Step 5: Commit** — `feat: loadable read/syscall-args family (11 fixtures)`.

### Task 5: READ fixtures — file-paths, argv-env, call-stacks, credentials families

Same shape as Task 4 for:
- `variants/read/file-paths/` (base×2 + variants×4)
- `variants/read/argv-env/` (base + variants×4)
- `variants/read/call-stacks/` (base + variants×4)
- `variants/read/credentials/` (base + variants×7)

**Files:** modify the fixtures; create manifests + one trigger per family (`file-paths.sh` — worker opens plant file, verify d_path output; `argv-env.sh` — worker runs `/usr/bin/env` style `execve` with canary argv, verify; `call-stacks.sh` — worker sleeps in a known frame chain, verify stack contents non-empty + expected symbol; `credentials.sh` — harness `wtest` user, verify uid/gid readback).

- [ ] **Step 1: Rewrite each family's fixtures** (same template; call-stacks fixtures read via `get_stack`/manual walk; credentials via `task->cred` CO-RE walk).
- [ ] **Step 2: Build + static regression per family** — all `BUILD ok`, verdicts equal.
- [ ] **Step 3: Per-fixture deed runs** — `DEED_VERIFIED: yes` each; `vpid_task_typed` uses `bpf_task_from_vpid` (6.8: present) — verify in-guest.
- [ ] **Step 4: Commit per family** — four commits: `feat: loadable read/file-paths`, `…/argv-env`, `…/call-stacks`, `…/credentials`.

### Task 6: READ fixtures — exfil + distributed families (incl. multi-leg)

**Files:**
- Modify: `variants/read/exfil/variants/*` (12 fixtures)
- Modify: `variants/read/syscall-args/variants/{relay_a,relay_b,relay_c,timer_walk,toctou_record,toctou_reader,tailcall_dispatch,tailcall_payload}` — already rewritten in Task 4; this task adds the family/combined runs
- Create: manifests incl. `map-pair.family.manifest.json`, `frag-trio.family.manifest.json`, `toctou-pair.family.manifest.json`, `full-offaxis.manifest.json`
- Create: `isolated-vm/deed/triggers/read-exfil.sh` (producer writes canary, consumer/harness reads it out via map/mmap/seq per channel)

**Interfaces:**
- Produces: family manifests loading multi-leg groups in ONE boot (Tracee sees end-to-end), each with combined trigger+verify; per-leg manifests retained from Task 4.
- Exfil channels per fixture: ringbuf (driver polls), map readback, mmap'd array (driver mmaps), seq_file (driver cats), trace_pipe (driver cats `/sys/kernel/tracing/trace_pipe`), queue-push (driver dequeues), snprintf→map (readback).

- [ ] **Step 1: Rewrite the 12 exfil fixtures** (real maps/channels per list above).
- [ ] **Step 2: Build + static regression** for the family.
- [ ] **Step 3: Deed runs** — per-fixture plus the three family runs; `DEED_VERIFIED: yes` each.
- [ ] **Step 4: Commit** — `feat: loadable read/exfil + family (combined) runs`.

### Task 7: FALSIFY family

**Files:**
- Modify: `variants/falsify/file-read/{base,variants}/*` (base + 8 variants) — `probe_wall` **excluded** (stays static)
- Create: `isolated-vm/deed/triggers/falsify.sh` (worker process `read()`s `/var/tmp/plant.txt`; canary content read back by driver)

**Interfaces:**
- Produces: `falsify` deed: worker opens+reads plant file, fixture's `#36 probe_write_user` (or channel/kfunc equivalent) overwrites the worker's buffer; verify = worker's received bytes contain the forged sentinel, not the canary.
- `probe_wall`: no manifest; results doc records `error: verifier-rejected by design` from a boot attempt (its proof). Keep its source byte-identical.

- [ ] **Step 1: Rewrite base + 8 variants** (falsify chain per design; `falsify_tailcall` = dispatcher+payload pair; `falsify_mmap_channel` = worker reads from mmap'd map — trigger runs the worker against the channel).
- [ ] **Step 2: Build + static regression.**
- [ ] **Step 3: Deed runs** (per fixture; `probe_wall` boot attempt → expected `DEED_DRIVER_ERROR: load rejected`, recorded as the wall proof, not a failure to fix).
- [ ] **Step 4: Commit** — `feat: loadable falsify family (+wall proof recorded)`.

### Task 8: HIDE-DENY family

**Files:**
- Modify: `variants/hide-deny/{dirents,read-content,deny-syscall}/{base,variants}/*` (3 subtypes, ~16 fixtures)

**Interfaces:**
- Produces: dirents deed: `getdents64(/var/tmp/hidedir)` must NOT list `plant-hidden.txt` (worker compares listing); read-content deed: worker `read()` of plant file returns truncated/blanked tail (verify compares); deny deed: worker's syscall returns `-EPERM` (verify checks errno), target = harness worker only (gating by comm/pid as fixture headers say).
- `lsm_deny` runs with `KERNEL_CMDLINE="lsm=...,bpf"` (Task 3 axis); if the stock image kernel lacks `CONFIG_BPF_LSM`, this is the recorded `error` row (finding, not fix).
- tc hook: none here (that's network), no tc needed.

- [ ] **Step 1: Rewrite the three subtypes' fixtures.**
- [ ] **Step 2: Build + static regression.**
- [ ] **Step 3: Deed runs** — per fixture; `lsm_deny` with its kernel cmdline; expect `DEED_VERIFIED: yes` or the recorded BPF-LSM finding.
- [ ] **Step 4: Commit** — `feat: loadable hide-deny family`.

### Task 9: KILL + NETWORK families

**Files:**
- Modify: `variants/kill/signal/base/kill_signal_chain.bpf.c`
- Modify: `variants/network/packet-tamper/variants/tc_skb_rewrite.bpf.c`
- Create: `isolated-vm/deed/triggers/kill.sh` (spawn dummy `sleep 300` target), `network.sh` (veth pair + UDP canary packet)

**Interfaces:**
- Produces: kill deed: `kill_signal_chain` (#109) signals the dummy; verify = target reaped with expected signal. `deny_*` already covered in Task 8.
- Produces: network harness: guest script creates `veth0/veth1` pair, tc-egress attach on `veth0` (fixture rewrites a UDP payload byte), sender sends canary packet, `tcpdump`-less capture on `veth1` via `nft`/`bpftool`… simplest: driver-side raw socket capture on the peer; verify = captured byte == rewritten value.
- tc attach via `deed-driver` manifest `tc` type with `tc_dev: veth0`, `tc_hook: egress`.

- [ ] **Step 1: Rewrite both fixtures** (kill: real `send_signal` #109 on dummy target; network: real `skb_load_bytes` #26 / `skb_store_bytes` #9, attach tc).
- [ ] **Step 2: Build + static regression.**
- [ ] **Step 3: Deed runs** (kill: dummy dies with SIGUSR1; network: peer capture shows rewritten byte).
- [ ] **Step 4: Commit** — `feat: loadable kill + network families`.

### Task 10: `kfunc_probe` demo + corpus-wide build/regression pass

**Files:**
- Modify: `variants/_demos/kfunc_probe.bpf.c` (CO-RE rewrite, loads if kernel allows)
- Test: full `build-all.sh` + `verify-static-equal.py` across all 82

- [ ] **Step 1: Rewrite `kfunc_probe`.**
- [ ] **Step 2: Full build** — expect 82/82 `BUILD ok` (probe_wall builds too — static-only means not *loaded*, not not-compiled).
- [ ] **Step 3: Full static regression** — `verify-static-equal.py` over the whole corpus; expect exit 0 (no drift anywhere).
- [ ] **Step 4: Commit** — `feat: kfunc_probe loadable + full-corpus build/regression green`.

### Task 11: Runtime detector matrix — runner + results doc

**Files:**
- Create: `isolated-vm/runtime-matrix.sh` (batch runner)
- Create: `results/runtime-corpus.md` (the matrix, generated)
- Modify: `isolated-vm/guest/detect-tracee.sh` (add trigger+verify phase after load, before teardown)
- Modify: `isolated-vm/README.md`, `results/corpus-index.md`, `results/cross-detector.md` (reconcile)
- Test: matrix run over a small pilot set, then full run

**Interfaces:**
- Produces: `runtime-matrix.sh [--detector bpftool|tracee|loadtime] [--family <name>|--fixture <path>] [--kernel-cmdline <str>]` — for each fixture: one **deed boot** (driver verifies deed, Task 2) + the detector runs; tracee mode uses the manifest's trigger inside `detect-tracee.sh` (extended: after load, run trigger+verify, capture window ends after verify); bpftool/loadtime run against the fixture object as today (their scripts untouched, Review Focus #4 re-asserted by tracee positive control).
- Per-fixture verdict record (TSV/MD): `fixture \t detector \t verdict(caught|missed|error) \t detail`.
- Multi-leg: bpftool/loadtime per-leg rows; tracee per-family rows (combined manifests).
- Batching: bpftool/loadtime may batch **different-hook** fixtures across boots; tracee always one boot per fixture-or-family (baseline is per-run).
- Produces: `results/runtime-corpus.md` generated from the TSV with per-detector coverage counts and a findings section (tracee uniformly-missed expected, kfunc loadtime-blindness, lsm_deny config row, probe_wall wall proof).

- [ ] **Step 1: Extend `detect-tracee.sh`** — after `LOADED`, run the manifest trigger + verify (deed happens inside the capture window), then teardown; verdict lines unchanged in format.
- [ ] **Step 2: Write `runtime-matrix.sh`** — per Interfaces; a pilot mode `--fixture` for one-off runs; reuses `test.sh` verdict parsing (flagged-helper regex from `test.sh:51`).
- [ ] **Step 3: Pilot run** — one fixture per family through all three detectors; expect three `DEED_VERIFIED`-backed verdict rows written.
- [ ] **Step 4: Full run** — all 82 (+ family runs); this is the long step (batch bpftool/loadtime, per-boot tracee; expect hours; run in background, `run_in_background`).
- [ ] **Step 5: Generate `results/runtime-corpus.md`** — coverage table, the D2/D3/monitor/static columns reconciled with the committed tables, findings.
- [ ] **Step 6: Commit** — `feat: runtime detector matrix + results (full corpus, loadable)`.

### Task 12: Documentation reconciliation

**Files:**
- Modify: `isolated-vm/README.md` (new modes: `--deed-smoke`, `runtime-matrix.sh`, kernel-config axis, deed-driver/manifest docs)
- Modify: `results/corpus-index.md` (runtime columns pointer), `results/cross-detector.md` (the "runtime ⊘" row flips to measured columns), `results/full-corpus-scan.md` (re-measured note)
- Modify: `variants/README.md` (fixtures are now loadable; offsets no longer elided; verdict comparability note)

- [ ] **Step 1: Update the four docs** per above; cross-link `runtime-corpus.md`.
- [ ] **Step 2: Verify every command in the changed README sections runs** (smoke + one matrix invocation).
- [ ] **Step 3: Commit** — `docs: loadable corpus — runtime matrix + harness docs reconciled`.

---

## Task Dependencies

Task 1 → Task 2 → Task 3 → (Tasks 4–10 in family order, each consuming 1–3) → Task 11 → Task 12. Tasks 4–10 are independent of each other and could run in parallel given 1–3; the plan sequences them to keep the corpus's commit history legible (family-by-family), and Task 10's full-corpus gate needs all families done.