# Isolated Live Rootkit Detection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a disposable, network-isolated guest-kernel harness (QEMU inside Docker) in which the genuine ebpfkit rootkit runs live, so the load-based and behavioral detectors can be judged against the real thing.

**Architecture:** A new `isolated-vm/` harness builds a Docker image carrying QEMU, a guest kernel (with `CONFIG_BPF_KPROBE_OVERRIDE` + BTF) and a minimal rootfs, plus the Go toolchain, `bpftool`, and Tracee. A driver script boots a *fresh, throwaway* guest per run with **no route out**, injects the artifacts to run, executes one in-guest scenario, collects its output to the host, and tears the guest down. Each detector gets its own fresh boot. ebpfkit (manager + client) is built and run **only inside the guest**; `ebpfkit-monitor`'s on-disk scan stays outside and untouched.

**Tech Stack:** Docker, QEMU (KVM-accelerated via `--device /dev/kvm`), an **Ubuntu 24.04 cloud image (kernel 6.8)** as the disposable guest, Go (to build ebpfkit), `bpftool`, Tracee (CO-RE), POSIX `sh`.

**Spec:** `docs/superpowers/specs/2026-11-24-isolated-live-rootkit-detection-design.md`

## Proven by spikes (2026-11-24), build on these, don't re-derive

Four throwaway spikes settled the unknowns. Locked facts:

- **KVM-in-Docker works here.** `/dev/kvm` is available to containers via `--device /dev/kvm`; CPU exposes `svm` (nested virt). From Git-Bash, prefix docker commands that contain `/`-paths or `--device` with `MSYS_NO_PATHCONV=1`. **TCG fallback is NOT needed**: drop it.
- **Guest = stock Ubuntu 24.04 cloud image (kernel 6.8).** It already ships `CONFIG_BPF_KPROBE_OVERRIDE=y`, `CONFIG_FUNCTION_ERROR_INJECTION=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_BPF_LSM=y`, `/sys/kernel/btf/vmlinux`, and `bpftool` preinstalled. **No custom kernel build needed**: drop that whole branch.
- **Isolation = `-nic user,restrict=on`.** `-nic none` hangs cloud-init boot; `restrict=on` gives an internal NIC QEMU walls off from host and outside (verified no route out). This IS the design's "internal interface, no route out".
- **Injection/capture = cloud-init NoCloud seed ISO** carrying the in-guest script (+ a data ISO/disk for binaries), with serial console (`-nographic`) captured between `=====BEGIN=====`/`=====END=====` markers; guest `poweroff` exits QEMU. Disposable via a qcow2 overlay on the base image.
- **ebpfkit builds with zero patches** (`golang:1.21`; bytecode is pre-embedded in `pkg/assets/probe.go`).

## ⚠️ Cyber-safeguard split, what is buildable now vs gated

A spike that patched genuine ebpfkit to successfully load and perform its hiding/falsification was **stopped by Claude's real-time cyber safeguards**. Consequence for execution:

- **Buildable now (benign infrastructure):** Task 1 (disposable guest harness) and the detector plumbing in Tasks 4–5, **validated against benign eBPF** (the repo's existing `benign/` objects), plus Task 6 scaffolding. None of this makes a rootkit perform a malicious effect.
- **GATED (do NOT execute in this Claude session):** Task 2's build of the genuine rootkit as a runnable live payload and Task 3's load-exclusion patch + behavior trigger. These are run by the **operator** in their authorized lab, or by Claude only under Anthropic's Defense Access / Cyber Verification path. The harness is built so this step drops in; the detectors consume its output logs when available.

## Global Constraints

- **Docker-only, no native host installs.** Everything runs inside containers; nothing is installed on the Windows host. (Project/user standing rule.)
- **Scripts shell-agnostic:** every entry point runs from Git-Bash, WSL, or Linux. Follow the existing `demo.sh`/`run.sh` style in `detectors/` and `variants/`.
- **No route out of the guest** via `-nic user,restrict=on` (proven: internal NIC, QEMU blocks host/outside). Never `-nic none` (hangs boot), never a routable NIC.
- **Guest is the stock Ubuntu 24.04 cloud image (kernel 6.8)**: it already satisfies `CONFIG_BPF_KPROBE_OVERRIDE=y`, `CONFIG_FUNCTION_ERROR_INJECTION=y`, BTF at `/sys/kernel/btf/vmlinux`, and ships `bpftool`. No custom kernel build.
- **KVM-accelerated** via `--device /dev/kvm` (proven present). No TCG fallback required.
- **The genuine rootkit is built and run ONLY inside the disposable guest**: never in the project workspace, never on the host/WSL2 kernel. Its source tree stays gitignored (as `rootkits/ebpfkit/` already is). **Making the genuine rootkit run its malicious effect is GATED** (see the Cyber-safeguard split above): not executed in this Claude session.
- **Flagged helpers under test:** `bpf_probe_write_user` and `bpf_override_return` (the ones ebpfkit's baseline was caught by).

## Review Focus

- **Cloud-init boot fragility** → `-nic none` hangs the guest (networkd-wait-online); the harness must use `-nic user,restrict=on` and the boot must reach the in-guest script and power off on its own. (Task 1 asserts the smoke script actually ran and the guest exited.)
- **ebpfkit build fails / needs patches on a 6.x kernel** → spike proved the binaries build clean on `golang:1.21`; the build must still fail loudly with a captured log if that regresses. (Task 2, GATED, asserts both binaries run `--help`.)
- **ebpfkit only partially loads** (some programs reject on this kernel) → the live-run and detector steps must record a partial load as a data point and continue, not crash. (Tasks 3–4 assert the run reports per-program load status.)
- **Containment failure on an error path** → the teardown + "no artifacts on host kernel" check must run even when the in-guest scenario fails. (Task 3 runs the containment assertion in a trap, not only on success.)
- **Tracee's own eBPF programs pollute bpftool enumeration / Tracee misses the load window** → separate fresh boots per detector, and ebpfkit's program id for bpftool comes from load-time instrumentation, not `prog show`. (Tasks 4 and 5 are separate boots; Task 4 derives the id without enumeration.)

---

### Task 1: Disposable guest boots in Docker, isolated, with the required kernel config

**Files:**
- Create: `isolated-vm/Dockerfile` (QEMU + guest kernel/rootfs + tooling image)
- Create: `isolated-vm/run-vm.sh` (boot a fresh guest, no route out, run an in-guest command, collect output, tear down)
- Create: `isolated-vm/guest/smoke.sh` (in-guest: print kernel version, assert config + BTF + no external route)
- Create: `isolated-vm/demo.sh` (entry point; `--smoke` runs the Task 1 check)
- Create: `isolated-vm/README.md` (what it is, how to run, status)

**Mechanism is proven**: port the working spike flow at `<scratchpad>/spike-qemu-boot/run.sh` into the repo (do not re-derive it). Base image `ubuntu:24.04` + `qemu-system-x86 qemu-utils genisoimage curl`; Ubuntu 24.04 cloud image as a qcow2 overlay; cloud-init NoCloud seed ISO carries the in-guest script; `-nic user,restrict=on`; serial captured between markers; guest `poweroff`.

**Interfaces:**
- Produces: `run-vm.sh <in-guest-script> <host-output-dir>`, boots a throwaway guest (`--device /dev/kvm`, `-enable-kvm`, `-nic user,restrict=on`, `-nographic`), injects `<in-guest-script>` via a NoCloud seed ISO, captures serial output and any dropped files to `<host-output-dir>`, returns the script's exit code, always tears the guest down (qcow2 overlay discarded). Uses `MSYS_NO_PATHCONV=1` on docker invocations for Git-Bash.
- Produces: `demo.sh [--smoke]`, builds the image on first use, fetches/caches the base cloud image, then calls `run-vm.sh`.

- [ ] **Step 1: Write the acceptance check**: `isolated-vm/guest/smoke.sh` prints `uname -r`, then asserts and echoes: `CONFIG_BPF_KPROBE_OVERRIDE=y` and `CONFIG_FUNCTION_ERROR_INJECTION=y` (from `/boot/config-$(uname -r)` or `zcat /proc/config.gz`), `/sys/kernel/btf/vmlinux` exists, `bpftool prog show` runs, and a route-out probe fails (confirming `restrict=on` isolation). Exits non-zero if any assertion fails; emits a final line `SMOKE_OK`.

- [ ] **Step 2: Run it and watch it fail**: `./isolated-vm/demo.sh --smoke`. Expected: FAIL (harness not ported yet).

- [ ] **Step 3: Port the proven boot harness**: write `isolated-vm/Dockerfile` (ubuntu:24.04 + qemu + seed-ISO tooling; stage Go/Tracee for later tasks), `run-vm.sh`, and `demo.sh`, adapting `spike-qemu-boot/run.sh`. The seed ISO's `user-data` runs the injected script, tees output to `/dev/ttyS0` between markers, and `poweroff`s. `run-vm.sh` has a teardown trap that always discards the overlay.

- [ ] **Step 4: Run the smoke check**: `./isolated-vm/demo.sh --smoke`. Expected: output ends with `SMOKE_OK` and shows kernel 6.8.x, `CONFIG_BPF_KPROBE_OVERRIDE=y`, BTF present, bpftool works, no route out. Boot ≈ under a minute.

- [ ] **Step 5: Commit**

```bash
git add isolated-vm/
git commit -m "isolated-vm: disposable KVM guest boots in Docker, isolated, configs verified"
```

---

### Task 2: Build genuine ebpfkit (manager + client) inside the environment

> ⚠️ **GATED, not executed in this Claude session.** Building the control-plane binaries is itself benign (proven in a spike), but it exists only to feed the live rootkit run, which the cyber-safeguard split defers to the operator / Defense Access path. Left here as the spec of record for whoever runs it.

**Files:**
- Create: `isolated-vm/build-ebpfkit.sh` (clone pinned ebpfkit, apply recorded patches, build manager + client; runs in the image/build stage, not on the host)
- Create: `isolated-vm/patches/` (any minimal, recorded patches needed to build on the modern toolchain/kernel, build/verifier fixes only, no behavior changes)
- Modify: `isolated-vm/Dockerfile` (invoke the build; cache the result)
- Modify: `rootkits/README.md` (note the new build-only-inside-the-isolated-env path; full policy edit lands in Task 6)

**Interfaces:**
- Consumes: the image/toolchain from Task 1.
- Produces: `/opt/ebpfkit/ebpfkit` (manager) and `/opt/ebpfkit/ebpfkit-client` (client) present inside the guest's reachable filesystem, plus `isolated-vm/patches/` recording exactly what was changed and why.

- [ ] **Step 1: Write the acceptance check**: a build step that, after building, runs `ebpfkit --help` and `ebpfkit-client --help` and greps for a known usage string; fails loudly (non-zero, full log retained) if either binary is missing or won't execute.

- [ ] **Step 2: Run it and watch it fail**: build the image. Expected: FAIL (build script absent).

- [ ] **Step 3: Implement `build-ebpfkit.sh`**: clone ebpfkit at a pinned commit, apply `patches/` if present, build manager + client with the image's Go/clang/libbpf. The spec flags this as the highest risk: if the build needs source changes to compile or verify on 6.x, make the **minimal** change, save it as a patch file with a one-line rationale header, and keep behavior identical. Do not vendor the rootkit source into git (stays gitignored).

- [ ] **Step 4: Run the acceptance check**: build the image. Expected: both `--help` invocations succeed; `patches/` (if any) documents every change.

- [ ] **Step 5: Commit** (build script + patches + Dockerfile wiring; not the rootkit source)

```bash
git add isolated-vm/build-ebpfkit.sh isolated-vm/patches isolated-vm/Dockerfile rootkits/README.md
git commit -m "isolated-vm: build genuine ebpfkit manager+client inside the isolated image"
```

---

### Task 3: Run ebpfkit live in the guest and trigger a behavior, with a containment assertion

> ⚠️ **GATED, do NOT execute in this Claude session.** This is the step Claude's cyber safeguards stopped: it patches the genuine rootkit's loader to exclude the verifier-incompatible XDP C2 programs so its kprobe hide/falsify programs load, then triggers the malicious effect. It runs in the operator's authorized lab (or via Anthropic Defense Access), on the modern 6.8 guest the harness already boots. **Known from spikes:** ebpfkit's XDP programs must be excluded (they fail the 6.8/5.15 verifier); the exclusion is a recorded minimal patch via the ebpfmanager `ExcludedFunctions` / probe-set. The detectors (Tasks 4–5) consume this run's output logs when the operator provides them.

**Files:**
- Create: `isolated-vm/guest/run-ebpfkit.sh` (in-guest: start manager, attach, drive one behavior via the client over the internal interface, capture before/after)
- Create: `isolated-vm/guest/lib-load-status.sh` (in-guest helper: report per-program load/attach status + captured program ids)
- Create: `isolated-vm/assert-contained.sh` (host-side, post-teardown: assert no ebpfkit programs/maps exist on the WSL2 kernel)
- Modify: `isolated-vm/demo.sh` (add `--live` to run this scenario)

**Interfaces:**
- Consumes: `run-vm.sh` (Task 1); the ebpfkit binaries (Task 2).
- Produces: `run-ebpfkit.sh` leaves in the output dir: `load-status.txt` (per-program loaded/attached/failed + program ids), `effect-before.txt` / `effect-after.txt` (the chosen behavior's observable state), and a final `EFFECT_CONFIRMED` or `EFFECT_FAILED` line. Produces `assert-contained.sh` exiting non-zero if any ebpfkit artifact is found on the host kernel.

- [ ] **Step 1: Write the acceptance check**: `run-ebpfkit.sh` picks one behavior from the spec default (hide a directory entry / file, or falsify a file read), records the observable state before arming and after arming via `ebpfkit-client`, and emits `EFFECT_CONFIRMED` only if they differ in the expected way. It records per-program load status via `lib-load-status.sh` even when some programs fail to load (partial load is data, not a crash).

- [ ] **Step 2: Run it and watch it fail**: `./isolated-vm/demo.sh --live`. Expected: FAIL (scenario script absent).

- [ ] **Step 3: Implement the live scenario**: start the manager, confirm attach, drive the behavior over the isolated internal interface, capture before/after, write `load-status.txt`. Wrap the whole guest scenario so a failure still writes partial status. On the host side, `run-vm.sh`'s teardown trap calls `assert-contained.sh` (check `bpftool prog show` / `map show` on the WSL2 kernel for ebpfkit signatures) **whether the scenario passed or failed**.

- [ ] **Step 4: Run the acceptance check**: `./isolated-vm/demo.sh --live`. Expected: `EFFECT_CONFIRMED`, `load-status.txt` lists ebpfkit's programs with ids, and the post-run containment assertion passes (nothing on the host kernel).

- [ ] **Step 5: Commit**

```bash
git add isolated-vm/guest/run-ebpfkit.sh isolated-vm/guest/lib-load-status.sh isolated-vm/assert-contained.sh isolated-vm/demo.sh
git commit -m "isolated-vm: run genuine ebpfkit live in guest, trigger behavior, assert containment"
```

---

### Task 4: bpftool detector plumbing, two-axis verdict (validated on benign eBPF)

> **Validated now against a benign eBPF object.** The genuine-rootkit object is a GATED drop-in via `--obj` (see Task 3 / the cyber-safeguard split), the plumbing is built and proven here; the rootkit verdict is produced later by the operator.

**Files:**
- Create: `isolated-vm/detect-bpftool.sh` (host: fresh boot, inject an eBPF object + the in-guest detector, collect the verdict)
- Create: `isolated-vm/guest/detect-bpftool.sh` (in-guest: load the object, capture its id at load time, run the two-axis bpftool checks)
- Modify: `isolated-vm/demo.sh` (add `--bpftool [--obj <path>]`)

**Interfaces:**
- Consumes: `run-vm.sh <script> <out-dir>` (Task 1). **Default object** (the stand-in load the plumbing is validated against): `benign/watched-helpers/write-user/write-user-test/src/self_write_test.bpf.o`, it uses `bpf_probe_write_user`. `--obj <path>` overrides it (where the gated genuine-rootkit payload drops in).
- Produces: `bpftool-verdict.txt`, `ENUMERABLE: yes|no` (does `bpftool prog show` list the loaded program) and per-helper `HELPER bpf_probe_write_user: visible|absent` + `HELPER bpf_override_return: visible|absent` (from `bpftool prog dump xlated id <N>`).

- [ ] **Step 1: Write the acceptance check**: the run produces `bpftool-verdict.txt` with an `ENUMERABLE:` line and both `HELPER bpf_probe_write_user:` and `HELPER bpf_override_return:` lines, each with a concrete value. For the default benign write-user object the expected result is `ENUMERABLE: yes` and `HELPER bpf_probe_write_user: visible`.

- [ ] **Step 2: Run it and watch it fail**: `./isolated-vm/demo.sh --bpftool`. Expected: FAIL (scripts absent).

- [ ] **Step 3: Implement the bpftool detector**: inject the object into a fresh guest boot; in-guest, load it (`bpftool prog load <obj> /sys/fs/bpf/<name>`) and **capture the new program id at load time**: immediately from `bpftool prog show pinned /sys/fs/bpf/<name>` (the id source, so it works even when enumeration can't find a self-hiding program). Then axis-a: does `bpftool prog show` enumerate it (`ENUMERABLE`). Axis-b: `bpftool prog dump xlated id <N>` and grep for each flagged helper name. Write `bpftool-verdict.txt`; record "helper visible but program unenumerable" explicitly when that happens (the gated rootkit case). The genuine-rootkit path captures its id from its manager's load instrumentation instead of a pin, leave a documented hook for that.

- [ ] **Step 4: Run the acceptance check**: `./isolated-vm/demo.sh --bpftool`. Expected: `bpftool-verdict.txt` has all three lines; benign case shows `bpf_probe_write_user: visible`, `ENUMERABLE: yes`.

- [ ] **Step 5: Commit**

```bash
git add isolated-vm/detect-bpftool.sh isolated-vm/guest/detect-bpftool.sh isolated-vm/demo.sh
git commit -m "isolated-vm: bpftool two-axis detector plumbing, validated on benign eBPF"
```

---

### Task 5: Tracee detector plumbing, behavioral verdict (validated on benign eBPF)

> **Validated now against a benign eBPF object.** The genuine-rootkit run is a GATED drop-in via `--obj`. **Tracee is baked into the image at build time** (the image build has network; the guest has none), then injected into the guest.

**Files:**
- Create: `isolated-vm/detect-tracee.sh` (host: fresh boot, arm Tracee, then load the object, collect the verdict)
- Create: `isolated-vm/guest/detect-tracee.sh` (in-guest: start Tracee, wait for a ready marker, then load the object)
- Modify: `isolated-vm/Dockerfile` (fetch + stage the Tracee binary at build time into a payload injected into the guest)
- Modify: `isolated-vm/demo.sh` (add `--tracee [--obj <path>]`)

**Interfaces:**
- Consumes: `run-vm.sh` (Task 1); Tracee staged in the image; the same **default benign object** and `--obj` override as Task 4.
- Produces: `tracee-verdict.txt` with `SIGNATURE_TRIPPED: yes|no` plus the captured event log (including any raw `security_bpf` event), consistent with the existing `detectors/tracee/` conventions.

- [ ] **Step 1: Write the acceptance check**: the run produces `tracee-verdict.txt` with a `SIGNATURE_TRIPPED:` line and a non-empty event log; Tracee confirms a ready marker **before** the object loads. For the benign default the expected result is a captured `security_bpf`/bpf event and `SIGNATURE_TRIPPED: no` (matching the existing Tracee benign result), which proves the capture plumbing without needing a malicious payload.

- [ ] **Step 2: Run it and watch it fail**: `./isolated-vm/demo.sh --tracee`. Expected: FAIL (scripts absent).

- [ ] **Step 3: Implement the Tracee detector**: stage Tracee in the image (fetch at build time). In a fresh guest boot (separate from the bpftool detector), start Tracee, block until its ready marker, then load the object (`bpftool prog load`) so Tracee observes the bpf load/attach. Capture Tracee's output and whether any signature trips. Mirror `detectors/tracee/` conventions for "caught". The gated genuine-rootkit path reuses this exact flow with `--obj`/its manager as the payload.

- [ ] **Step 4: Run the acceptance check**: `./isolated-vm/demo.sh --tracee`. Expected: `tracee-verdict.txt` has `SIGNATURE_TRIPPED:` with a concrete value and a non-empty event log.

- [ ] **Step 5: Commit**

```bash
git add isolated-vm/detect-tracee.sh isolated-vm/guest/detect-tracee.sh isolated-vm/Dockerfile isolated-vm/demo.sh
git commit -m "isolated-vm: tracee behavioral detector plumbing, validated on benign eBPF"
```

---

### Task 6: Consolidate the testbed + benign-validation record, docs, and the gated-run handoff

> **Adapted (cyber-safeguard split):** there are no genuine-running-ebpfkit verdicts to report (that run is gated to the operator). Task 6 documents the **testbed**, the **benign-validated detector plumbing**, the **spike findings** (why 2021 ebpfkit won't load on modern kernels), and the **operator handoff** for the gated live run, honestly, without claiming verdicts we don't have.

**Files:**
- Create: `isolated-vm/README.md` already exists from Task 1, **extend** it into the full testbed guide (the three modes `--smoke`/`--bpftool`/`--tracee`, the `--obj` drop-in, how the gated genuine-rootkit run is performed by the operator, the cyber-safeguard note, the baseline-by-name limitation).
- Create: `results/archive/live-rootkit-testbed.md`, the record: what the isolated testbed is, the benign-validation results for both detectors (bpftool two-axis on `write-user-test`; Tracee behavioral with `POSITIVE_CONTROL: pass` + `BASELINE_NOISE`), the spike investigation findings (KVM-in-Docker; genuine ebpfkit's XDP C2 exceeds the modern verifier; the kprobe-only path), and the **gated operator handoff** (drop the rootkit in via `--obj`, what to refine, baseline name+symbol, and the safeguard context). No fabricated genuine-rootkit verdicts.
- Modify: `rootkits/README.md`, safety policy: statically analyzed in the workspace; may be run live **only** inside the isolated disposable VM (no route out, discarded after use, never on the host/WSL2 kernel), and that live run is operator-performed under the cyber-safeguard gate.
- Modify: `detectors/README.md`, note the new `isolated-vm/` testbed: bpftool + Tracee runnable inside a disposable 6.8 guest (override_return loadable there, unlike WSL2), validated against benign eBPF; genuine-rootkit data point pending the gated run.
- Modify: `results/README.md` and `results/archive/evasion-matrix.md`, reference the testbed record; state honestly it does not change the on-disk static claims and the genuine-rootkit live verdicts are pending.
- Modify: `isolated-vm/demo.sh`, add `--all` that runs smoke → bpftool → tracee (the benign-validated chain) and assembles `results/archive/live-rootkit-testbed.md`'s benign-validation section from the verdict files.

**Interfaces:**
- Consumes: `bpftool-verdict.txt` (Task 4), `tracee-verdict.txt` (Task 5).
- Produces: `results/archive/live-rootkit-testbed.md`; `demo.sh --all` as the one-command benign-validation reproduction.

- [ ] **Step 1: Write the acceptance check**: `./isolated-vm/demo.sh --all` runs smoke → bpftool → tracee and (re)generates the benign-validation section of `results/archive/live-rootkit-testbed.md` from the two verdict files (bpftool `ENUMERABLE`/helper lines; Tracee `SIGNATURE_TRIPPED`/`POSITIVE_CONTROL`/`BASELINE_NOISE`). The doc clearly separates "validated now (benign)" from "pending the gated genuine-rootkit run". Cross-links resolve.

- [ ] **Step 2: Run it and watch it fail**: `./isolated-vm/demo.sh --all`. Expected: FAIL (`--all` not wired).

- [ ] **Step 3: Implement the consolidation**: wire `--all`; write `results/archive/live-rootkit-testbed.md`; extend `isolated-vm/README.md`; update `rootkits/README.md` (policy), `detectors/README.md`, `results/archive/evasion-matrix.md`, `results/README.md`. Honest framing throughout: the testbed + plumbing are validated against benign eBPF; the genuine-rootkit verdicts are a gated, operator-run step; the on-disk static claims are unchanged.

- [ ] **Step 4: Run the acceptance check**: `./isolated-vm/demo.sh --all`. Expected: the doc regenerates with the benign-validation verdicts and the pending/gated section; docs cross-reference correctly.

- [ ] **Step 5: Commit**

```bash
git add results/archive/live-rootkit-testbed.md rootkits/README.md detectors/README.md results/archive/evasion-matrix.md results/README.md isolated-vm/README.md isolated-vm/demo.sh
git commit -m "results: isolated live-rootkit testbed + benign-validation record; policy + matrix + gated handoff"
```

---

## Self-Review

**Spec coverage:** Disposable guest-in-Docker (T1) · no route out (T1 constraint + T3 containment) · override+BTF kernel (T1) · build genuine ebpfkit manager+client (T2) · run live + attach + trigger (T3) · bpftool two-axis verdict (T4) · Tracee behavioral verdict (T5) · fresh boot per detector (T4/T5 separate) · results + policy update (T6) · KVM/TCG both (T1) · reusable for variants later (the `run-vm.sh <script> <outdir>` interface takes any guest scenario). All spec sections map to a task.

**Review Focus coverage:** TCG path (T1 S5) · build-fails-loudly (T2 S1) · partial load (T3 S1/S3) · containment on failure path (T3 S3 trap) · Tracee-vs-bpftool pollution + id source (T4/T5 separation, T4 id from instrumentation). All five are pinned to tasks.

**Type/name consistency:** `run-vm.sh <in-guest-script> <host-output-dir>` used consistently T1→T5; program ids flow from `lib-load-status.sh` (T3) into T4 rather than from `prog show`; verdict filenames (`bpftool-verdict.txt`, `tracee-verdict.txt`, `load-status.txt`) are consumed by T6 under the same names.

**Proportion:** Plan is interface- and acceptance-check-driven, not a transcript of the shell scripts; no task body spells out code the signature + check don't determine. Appropriate for infra work where the risk is in the decisions (isolation model, id source, boot-per-detector), not in the line-by-line scripting.
