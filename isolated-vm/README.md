# isolated-vm

Docker-only harness that boots a **disposable** Ubuntu 24.04 guest (kernel 6.8,
stock cloud image) under QEMU/KVM, runs an injected script as root, captures the
output, and discards the guest. The harness and detector plumbing are benign
infrastructure; **no rootkit code is in this directory**.

Record of results: [`../results/live-rootkit-testbed.md`](../results/live-rootkit-testbed.md).

## Prerequisites

- **Docker running** (Docker Desktop on Windows/macOS, or `dockerd` on Linux). Everything runs in
  containers — nothing is installed on your host.
- **KVM must be available to containers.** This testbed is KVM-accelerated and has **no software
  (TCG) fallback**, so it will not boot on a machine without nested virtualization. Check first:

  ```sh
  # Git-Bash / MSYS: the MSYS_NO_PATHCONV=1 prefix is REQUIRED (see below). Linux/WSL: drop it.
  MSYS_NO_PATHCONV=1 docker run --rm --device /dev/kvm alpine ls -l /dev/kvm
  ```

  Success prints the device (`crw-rw---- ... /dev/kvm`); an error means KVM is unavailable.

  > **Git-Bash gotcha:** without `MSYS_NO_PATHCONV=1`, Git-Bash rewrites `/dev/kvm` into a Windows
  > path and Docker fails with `error gathering device information while adding custom device "C"`.
  > That is **not** a missing-KVM error — just a path-rewrite. The testbed scripts (`demo.sh`,
  > `run-vm.sh`) already set `MSYS_NO_PATHCONV=1` internally, so this only bites the manual check above.
- **Run every command from the repository root** (the paths below are written that way).
- **First run is slow (~700 MB of downloads).** It fetches the Ubuntu 24.04 cloud image (~620 MB)
  and builds a Docker image that pulls Tracee (~100 MB+) — expect several minutes. Both are cached
  (under `isolated-vm/.cache/` and the Docker image), so later runs just boot the guest (roughly a
  minute per mode).

## Running the tests (step by step)

All commands run from the **repository root**.

1. **Check the prerequisites** — Docker is running and KVM is available (the `docker run --rm
   --device /dev/kvm ...` check above returns the device, not an error). No KVM, no boot.
2. **Smoke test first** (builds the image + fetches the cloud image on the first run — several
   minutes; cached afterwards):

   ```sh
   ./isolated-vm/demo.sh --smoke
   ```

   Success ends with `SMOKE_OK` (see Expected output). If this fails, fix it before the detectors —
   they share the same boot path.
3. **Run each detector on the default benign object** (`benign/watched-helpers/write-user/write-user-test`, which uses
   `bpf_probe_write_user`); each boots its own fresh guest:

   ```sh
   ./isolated-vm/demo.sh --bpftool      # writes bpftool-verdict.txt
   ./isolated-vm/demo.sh --tracee       # writes tracee-verdict.txt
   ```
4. **Or run the whole benign chain** and regenerate the record doc in one go:

   ```sh
   ./isolated-vm/demo.sh --all          # smoke -> bpftool -> tracee, updates results/live-rootkit-testbed.md
   ```
5. **Find the output** — verdict files and logs land under `isolated-vm/.cache/{bpftool,tracee}-out/out/`
   (`bpftool-verdict.txt`, `tracee-verdict.txt`, `guest.log`, `console.log`); the assembled benign
   record is `../results/live-rootkit-testbed.md`.
6. **Test any other compiled eBPF object** with the same detectors:

   ```sh
   ./isolated-vm/demo.sh --bpftool --obj path/to/object.bpf.o
   ./isolated-vm/demo.sh --tracee  --obj path/to/object.bpf.o
   ```

   This `--obj` path is also where a genuine-rootkit object is supplied for the gated run — see
   "The `--obj` drop-in and the gated genuine-rootkit run" below. (Supplying and preparing that
   object is the operator's step; this README documents only the benign harness, not how to build or
   weaponize a rootkit.)

## Modes

```
./isolated-vm/demo.sh --smoke                  # boot + kernel/BTF/bpftool/isolation checks -> SMOKE_OK
./isolated-vm/demo.sh --bpftool [--obj <.o>]   # two-axis bpftool detector -> bpftool-verdict.txt
./isolated-vm/demo.sh --tracee  [--obj <.o>]   # behavioral Tracee detector -> tracee-verdict.txt
./isolated-vm/demo.sh --loadtime [--obj <.o>]  # load-time helper-ID monitor -> loadtime-verdict.txt
KERNEL_CMDLINE='lsm=apparmor,integrity,bpf' \
  ./isolated-vm/demo.sh --deed-smoke          # deed-driver smoke on the kernel-config axis -> DEED_SMOKE_OK
./isolated-vm/demo.sh --all                    # smoke -> bpftool -> tracee on the benign object,
                                               # then regenerates the benign section of
                                               # results/live-rootkit-testbed.md
./isolated-vm/run-vm.sh <script> <out-dir>     # reusable: run any script in a fresh guest
```

Each detector run boots its own fresh guest (so one detector's state cannot pollute the other).
Default object is the benign `benign/watched-helpers/write-user/write-user-test`; verdicts land in
`.cache/{bpftool,tracee}-out/out/`.

- **bpftool verdict:** `ENUMERABLE` (is the program listed by `prog show`) plus per-helper
  `visible|absent` from `prog dump xlated`. Fails loudly if bpftool itself errors.
- **Tracee verdict:** `SIGNATURE_TRIPPED yes|no`, `POSITIVE_CONTROL` (a module load that must trip
  `kernel_module_loading`, proving the detector can fire), `BASELINE_NOISE` (signatures firing on
  the stock kernel at rest, subtracted). Fails loudly if Tracee is unarmed or crashes.
- **`--deed-smoke` (deed-driver + kernel-config axis):** boots the guest with `KERNEL_CMDLINE`
  provisioned into the bootloader — the *kernel-config axis*: where a technique needs more than the
  stock boot, the harness changes the guest, never the fixture — asserts the staged cmdline is
  present in `/proc/cmdline`, then runs the deed-driver on the trivial `deed/manifests/smoke.manifest.json`
  (a loadable tracepoint probe). Success ends `AXIS_CMDLINE: present`, `DEED_VERIFIED: yes`,
  `DEED_SMOKE_OK`; the verdict file is `.cache/deed-smoke-out/out/smoke-verdict.txt`. `KERNEL_CMDLINE`
  is required (the mode exists to test an axis; without it the run exits 64).

## Expected output

`--smoke` ends with `SMOKE_OK` (exit 0) after printing its checks:

```
KERNEL: 6.8.0-147-generic
PASS: CONFIG_BPF_KPROBE_OVERRIDE=y
PASS: BTF /sys/kernel/btf/vmlinux present
PASS: bpftool prog show works
PASS: non-loopback interface is UP with an IPv4 address
PASS: no route out: connect to 1.1.1.1/53 failed
SMOKE_OK
```

`--bpftool` on the benign default writes `bpftool-verdict.txt`:

```
PROG_ID: 32
ENUMERABLE: yes
HELPER bpf_probe_write_user: visible
HELPER bpf_override_return: absent
```

`--tracee` on the benign default writes `tracee-verdict.txt`:

```
POSITIVE_CONTROL: pass (module <name> -> kernel_module_loading)
BASELINE_NOISE: ftrace_hook:__x64_sys_ptrace ftrace_hook:__x64_sys_dup ... hooked_seq_ops
SIGNATURE_TRIPPED: no
```

(`PROG_ID` and the exact module name vary run to run; a non-6.8 kernel prints a `WARNING` but still
passes if the capability checks hold.) A run that can't prove the detector was live — bpftool
erroring, or Tracee unarmed/crashed — fails loudly with an `ERROR`/`FAILED` line and a non-zero exit
instead of a misleading "clean" verdict.

## Harness details

- Isolation: `-nic user,restrict=on` (guest has no route out). `-nic none` hangs cloud-init.
- Disposable: qcow2 overlay on the cached base image (`.cache/base.img`), deleted on exit.
- Script injected via a cloud-init NoCloud seed ISO (Tracee and the object via a data ISO);
  output read from the serial console between markers. Files the script writes to `/var/tmp/out`
  come back in `<out-dir>/out/`.
- `run-vm.sh` exits with the script's exit code. Outputs: `guest.log`, `console.log`.
- Requires Docker with `--device /dev/kvm`. Works from Git-Bash/WSL/Linux.

## Troubleshooting

- **`error gathering device information while adding custom device "C"` (Git-Bash):** not a KVM
  problem — Git-Bash rewrote the `/dev/kvm` path. Re-run the command with a `MSYS_NO_PATHCONV=1`
  prefix. The testbed scripts already do this internally, so it only affects the manual check command.
- **`/dev/kvm` not found / QEMU won't start:** KVM isn't exposed to containers (nested virt off, or
  Docker Desktop not sharing it). Run the KVM check in Prerequisites — there is no TCG fallback.
- **"Cannot connect to the Docker daemon":** Docker isn't running — start Docker Desktop / `dockerd`.
- **First run looks stuck:** it's downloading the cloud image and building the image; watch the
  Docker build output, give it a few minutes.
- **A detector exits non-zero with `ERROR`/`FAILED` and no verdict line:** that's intentional — the
  detector couldn't prove it was live (e.g. object failed to load, Tracee didn't arm), so it refuses
  to emit a misleading verdict. The `guest.log` / `console.log` in the out dir show why.
- **Reclaiming space:** `isolated-vm/.cache/` (cached base image + per-run outputs) is gitignored and
  safe to delete; it's re-created on the next run.

## The `--obj` drop-in and the gated genuine-rootkit run

`--bpftool --obj <path>` and `--tracee --obj <path>` run the same detectors on any compiled eBPF
object. That is the hook for the genuine-ebpfkit data point.

**This run is gated and operator-performed.** Claude's real-time cyber safeguards stopped a spike
that patched genuine ebpfkit to load and perform its hiding/falsification, and the safeguard covers
the whole session, so building it as a runnable payload and making it load and trigger (plan Tasks
2 and 3) were deliberately not done here. They are for the operator in an authorized lab (or Claude
under Anthropic's Defense Access / Cyber Verification path). No genuine-rootkit verdicts exist yet.

Operator notes, from the spikes:

- Run the rootkit **only inside this disposable guest**, never on the host or the WSL2 kernel.
- Genuine ebpfkit builds with zero patches (`golang:1.21`), but its 2021 pre-CO-RE bytecode does
  not load on modern kernels: its XDP network-C2 programs exceed the 6.8 verifier budget (and fail
  a different bounds check on 5.15), and its all-or-nothing loader then blocks everything. The
  chosen path is to exclude the XDP C2 and run the kprobe hide/falsify programs.
- **Known limitation: Tracee baseline subtraction matches by signature NAME only.** `ftrace_hook`
  and `hooked_seq_ops` fire on the stock kernel at rest, so a rootkit tripping only those would be
  masked. Refine matching to name plus symbol/arg before trusting a `SIGNATURE_TRIPPED: no`.
- The bpftool path ships the object base64 inside cloud-init user-data, which has a size limit; the
  genuine `main.o` is ~2.3 MB, so it will likely need the data-ISO route (as the Tracee path uses) rather than user-data.
- Tracee readiness relies on the pinned v0.23.2 `-l debug` output.

Status: Tasks 1, 4, 5, 6 done (benign-validated); Tasks 2-3 (genuine rootkit) gated/pending.

## Load-time helper-ID monitor (`--loadtime`)

`./isolated-vm/demo.sh --loadtime [--obj <path.o>]` runs a CO-RE eBPF monitor (source in `loadtime/`,
built into the image, shipped via the data ISO) that records the helper ids a program uses at
`BPF_PROG_LOAD`, from the kernel's own view. Output: `.cache/loadtime-out/out/loadtime-verdict.txt`
(`MONITOR_ARMED`, `LOAD_OBSERVED`, `HELPER_IDS`, `HELPER <name> (id N): seen`).

Mechanism: kprobe on `check_helper_call` (helper id = `insn->imm`) plus a kprobe on `bpf_check`
(prog name, to attribute helpers to a load). Feasibility on the Ubuntu 6.8.0-147 guest: the function is
not inlined but is a compiler clone, `check_helper_call.isra.0` (in kallsyms and
`available_filter_functions`); `insn` is still the 2nd argument. The clone suffix and argument order
are build-specific, so the monitor resolves the symbol from kallsyms at runtime, and the guest script
fails if no helper-call insns are captured. Kfunc calls go through `check_kfunc_call`, not this probe.

### Load-time monitor: coverage and operator notes

**Coverage is partial; read `absent` accordingly.** The monitor only sees helper calls verified by
`check_helper_call`. Kfunc calls are verified by `check_kfunc_call` and are NOT observed, so a
kfunc-based program yields `LOAD_OBSERVED: yes` with `HELPER bpf_probe_write_user: absent` and still
looks clean. An `absent` verdict is not proof of a benign program. The monitor also sees only loads
that happen AFTER it is armed; programs already loaded are invisible. Both facts are emitted as
`COVERAGE:` lines in `loadtime-verdict.txt`. Dropped events (ringbuf full, or the 1024-tid state map
full) would otherwise read as "helper absent", so the verdict fails (non-zero, no `LOAD_OBSERVED`)
if the drop counter is non-zero.

Limitations to address for the gated rootkit run (not fixed here):
- Attribution ties helpers to a load by `comm=bpftool` plus the truncated (15-char) `prog_name`,
  last match wins. That is fine for this controlled harness but not adversarially sound: names and
  comm are attacker-controlled and same-named loads are indistinguishable. For a real rootkit run,
  attribute by tid or by prog id.
- `find_sym` takes the first matching clone (`.isra.N` / `.constprop.N`) in kallsyms order, preferring
  the plain symbol only if present. The clone name and argument order are build-specific (verified
  only on 6.8.0-147).

## Unified front door: `test.sh`

```sh
./isolated-vm/test.sh <detector> <target>
```

- `<detector>`: `static-scan` | `ebpfkit-monitor` | `bpftool` | `tracee` | `loadtime`
- `<target>`: a benign case name (a dir under `benign/`, e.g. `write-user-test`) **or** a path to any
  compiled `.o` (an existing file wins; otherwise `benign/<name>/src/*.bpf.o`, built in Docker if absent).

| Detector | Runs in | Dispatches to |
|---|---|---|
| `static-scan` | Docker, no VM | `detectors/static-helper-scan/demo.sh` |
| `ebpfkit-monitor` | Docker, no VM | `ebpfkit-monitor report` on the ELF (`detectors/README.md`) |
| `bpftool` | fresh VM | `demo.sh --bpftool --obj <path>` |
| `tracee` | fresh VM | `demo.sh --tracee --obj <path>` |
| `loadtime` | fresh VM | `demo.sh --loadtime --obj <path>` |

Every run ends with `VERDICT <detector> <target>: caught|missed|error (...)` and a `DETAIL` pointer
(for VM modes, the `.cache/<detector>-out/out/<detector>-verdict.txt` file). "caught" means the detector
surfaced a flagged helper (`bpf_probe_write_user` / `bpf_override_return`) or, for `tracee`, tripped a
signature. `error` (exit 2) means no verdict could be produced, e.g. the object failed to load in the guest.

## Adding a program to test (compile + where to put it)

The **compile step is identical** for benign and malicious programs; only where you keep the source
and how you feed it differ. `.bpf.o` files are gitignored build artifacts — commit only `.bpf.c`.

**Compile (Docker-only, no host toolchain)** — from the directory holding your `.bpf.c`:

```sh
docker run --rm -v "$PWD:/w" -w /w alpine:3.20 \
  sh -c 'apk add --no-cache clang llvm >/dev/null && clang -O2 -g -target bpf -c my.bpf.c -o my.bpf.o'
```
(`test.sh` runs exactly this for you when a benign case's `.o` is missing.)

**Benign program** — a legitimate use of a flagged helper (a false-positive test):
- Store the source at `benign/<name>/src/<name>.bpf.c` (committed).
- Run one detector: `./isolated-vm/test.sh <detector> <name>` — the `.o` is auto-compiled if missing.
- The suite collects it automatically: `./run-detectors.sh` → it shows under **BENIGN** (caught = false positive).

**Malicious program** — a rootkit / evasion variant (a detection test):
- Keep the source/object wherever you like — it is **not committed** (untrusted; `*.o` is gitignored).
  A tidy convention is a gitignored `mal/<name>/` you create, parallel to `benign/`.
- Run one detector: `./isolated-vm/test.sh <detector> /path/to/mal.bpf.o`
- Auto-collected: anything in `mal/<name>/` shows under **MALICIOUS** on the next `./run-detectors.sh`
  / `test-suite.sh` (a `.bpf.c` that fails to compile is recorded as `error`, not skipped).
- Or put a path in the grouped summary: `./isolated-vm/test-suite.sh --mal /path/to/mal.bpf.o` → it shows under
  **MALICIOUS** (caught = detection). `--mal` is repeatable.
- The genuine rootkit is the gated, operator-run step; see the `--obj` section and `../rootkits/CANDIDATES.md`.

Target resolution: an existing file path always wins; otherwise the target is treated as a
`benign/<name>` case.

## Run everything: `test-suite.sh` (grouped benign/malicious summary)

Runs detector(s) across **all benign cases** (and any malicious objects you supply) and prints a
caught/missed summary **grouped by class** — the thesis evaluation view (benign caught = false
positive; malicious caught = detection).

```sh
./run-detectors.sh                                    # all STATIC detectors over every benign case (fast, no VM)
./isolated-vm/test-suite.sh                           # same as above
./isolated-vm/test-suite.sh --vm                      # + bpftool, tracee, loadtime (a fresh VM boot per run; slow)
./isolated-vm/test-suite.sh --detector bpftool        # only one detector
./isolated-vm/test-suite.sh --mal path/to/sample.o    # add a malicious object (repeatable)
./isolated-vm/test-suite.sh --vm --mal path/to/sample.o   # full matrix: all detectors, benign + that sample
```

Example summary (static detectors over the benign suite):

```
== BENIGN (caught here = FALSE POSITIVE) ==
  static-scan      error-injection  caught
  static-scan      write-user-test  caught
  static-scan      proc-metrics     missed
  ...
== MALICIOUS (caught here = DETECTION) ==
  (none) malicious objects are supplied by path via --mal <path.o>; the genuine rootkit is operator-run/gated.
== TOTALS (per detector; errors excluded from caught/missed) ==
  static-scan:     benign caught 2/5 (false positives, 0 error)  |  mal caught 0/0 (detections, 0 error)
  ebpfkit-monitor: benign caught 2/5 (false positives, 0 error)  |  mal caught 0/0 (detections, 0 error)
```

With no `--mal` the MALICIOUS group is empty — those objects are supplied by path (the genuine rootkit
is the gated, operator-run step; see the `--obj` section above and `../rootkits/CANDIDATES.md` for
sample candidates).

## Runtime detector matrix: `runtime-matrix.sh` (loadable corpus, Tasks 4–11)

Runs the three **runtime** detectors (`--bpftool` two-axis, `--tracee` behavioral, `--loadtime`
helper-ID monitor) over the **loadable 82-fixture evasion corpus** (`variants/`, Tasks 4–10), with
every verdict row backed by a real boot: a **deed boot** (the manifest's trigger + verify through
`deed/deed-driver`, staged the same way as `deed/run-deed.sh`) plus the detector boot. Recorded in
[`../results/runtime-corpus.md`](../results/runtime-corpus.md).

```sh
./isolated-vm/runtime-matrix.sh                      # all 82 fixtures, all detectors (hours of boots)
./isolated-vm/runtime-matrix.sh --pilot             # one fixture per family first (the recommended gate)
./isolated-vm/runtime-matrix.sh --detector tracee   # one detector stream (bpftool | loadtime | tracee | deed;
                                                     #   default all, in order: deed -> bpftool -> loadtime -> tracee)
./isolated-vm/runtime-matrix.sh --family read-exfil            # fixtures of one manifest family
./isolated-vm/runtime-matrix.sh --fixture read_g4             # one-off pilot run
./isolated-vm/runtime-matrix.sh --fixture lsm_deny --kernel-cmdline 'lsm=apparmor,integrity,bpf'
./isolated-vm/runtime-matrix.sh --fixture read_g4 --force     # re-run a fixture that already has rows
./isolated-vm/runtime-matrix.sh --plan             # dry run: print the scope, deed manifests and tracee units
./isolated-vm/runtime-matrix.sh --generate         # merge the partial TSVs -> results/runtime-corpus.{tsv,md}
```

- **Verdict record** per fixture and detector: `fixture <TAB> detector <TAB> caught|missed|error <TAB> detail`.
  `error` is a **recorded wall** — a kernel/verifier wall (the deed manifest exists, the driver
  records the kernel's rejection verbatim, and the detector load fails the same way) — a finding,
  never a silent skip. The driver hosts every attach type in the corpus (`perf_event` via a
  driver-owned cpu-clock carrier event, `bpf_iter` via link pin — the `driver-iter-perf-attach`
  follow-up), so the former attach-gap class no longer occurs in this run
  (`../results/runtime-corpus.md` splits the classes per fixture).
- **Resume:** partials append to `isolated-vm/.cache/runtime-matrix/{bpftool,loadtime,tracee}.tsv`
  (+ `deed-status.tsv`); a fixture with a row is skipped on re-invocation, so an interrupted run just
  re-invokes the same command. `--force` re-runs; `--generate` merges (last row wins).
- **Batching:** bpftool/loadtime boot once per fixture object; tracee boots once per
  fixture-or-family manifest (its baseline is per-run, so it never batches legs — the manifest's
  trigger + verify run *inside* the capture window via the extended `guest/detect-tracee.sh`);
  the deed stream batches <=6 manifests per boot, keeps `netsetup` ahead of `tc_skb_rewrite`, and
  gives `lsm_deny` a solo boot under its recorded kernel-config axis.
- **Kernel-config axis:** `--kernel-cmdline` (or `KERNEL_CMDLINE`) provisions the guest cmdline;
  with `expected-cmdline` staged, the guest asserts `/proc/cmdline` contains it (exit 5 otherwise) —
  the same data-driven assert as `deed/run-deed.sh`.
- Boot logs and per-run guest verdict files: `isolated-vm/.cache/runtime-matrix/logs/`.

## Deed harness: `deed/deed-driver.c`, manifests, `deed/run-deed.sh`

The matrix's **deed boot** runs a generic manifest-driven driver — harness code, living in `deed/`,
never in `variants/` (same harness/fixture separation as ever). One driver process loads every object
a manifest lists, attaches each program per its attach spec, runs the manifest's trigger command,
then its verify command:

```sh
# one disposable boot runs every listed manifest sequentially (batch only differing attach hooks)
KERNEL_CMDLINE='lsm=apparmor,integrity,bpf' \
  ./isolated-vm/deed/run-deed.sh isolated-vm/deed/manifests/<family>/<fixture>.manifest.json [...]
```

- **Driver verdict contract** (final stdout line, mirrored to stderr):
  `DEED_VERIFIED: yes` (exit 0 — attach ok, trigger ran, the verify command's stdout contains
  `DEED_OK`), `DEED_FAILED: <reason>` (exit 4 — loaded and attached, but the deed effect was not
  verified), `DEED_DRIVER_ERROR: <reason>` (exit 2 — manifest invalid, or a load/attach failure;
  this is what a **recorded wall** looks like). `run-deed.sh` exit 3 means the kernel-config
  axis assert failed. Per-manifest verdict files: `.cache/deed-run/out/deed-<name>-verdict.txt`.
- **Manifest conventions** (schema: `deed/manifest.schema.json`): `objects[].path` is a
  **basename** (`<fixture>.bpf.o`), resolved against the manifest's own directory — the runner
  finds the source as the unique `variants/**/<fixture>.bpf.c`, builds it in Docker under the
  corpus compile contract, and stages the object beside the manifest's copy. `attach` specs name
  the program plus its symbol/tracepoint/category (never two specs at the same hook in one
  manifest — schema validation rejects it before any object is opened). `trigger`/`verify`
  commands run through `/bin/sh -c` as root with the manifest's `env` map set on top of the
  inherited environment; family trigger scripts are referenced by their in-guest absolute path
  `/root/deed/triggers/<name>.sh`, and canary values (plant paths and contents, `comm` canaries,
  fixed buffer addresses) ride that `env` map.
- **Kernel-config axis:** `KERNEL_CMDLINE` (or `--kernel-cmdline` on `runtime-matrix.sh`) is
  staged into the data ISO as `expected-cmdline`; the guest asserts `/proc/cmdline` contains it
  and fails the boot otherwise — the same data-driven assert as `--deed-smoke`, and the recorded
  axis for `lsm_deny` is `lsm=apparmor,integrity,bpf` (BPF-LSM is off on the stock boot).

## Full workflow at a glance

```sh
# 1. one-time: confirm KVM (Git-Bash needs the MSYS_NO_PATHCONV prefix; Linux/WSL omit it)
MSYS_NO_PATHCONV=1 docker run --rm --device /dev/kvm alpine ls -l /dev/kvm

# 2. sanity-check the disposable guest boots
./isolated-vm/demo.sh --smoke                         # -> SMOKE_OK

# 3. run one detector against one target
./isolated-vm/test.sh static-scan write-user-test     # fast, no VM
./isolated-vm/test.sh bpftool    write-user-test      # boots a fresh VM

# 4. run the whole suite with the grouped summary
./run-detectors.sh                                    # static detectors, all benign cases
./isolated-vm/test-suite.sh --vm                      # + the VM detectors (slow)
```

## Historical result: WSL2-era demos (retired)

`detectors/bpftool/` and `detectors/tracee/` were privileged-container demos on the Docker Desktop WSL2
kernel (`6.6.87.2-microsoft-standard-WSL2`, run 2026-11-22). They were retired in favour of the VM modes
above (`--bpftool`, `--tracee`, `--loadtime`), which use a clean, known 6.8 kernel. Their recorded
findings are preserved here.

**bpftool (load, then `prog dump xlated`).** Same detection class as `ebpfkit-monitor` but it inspects a
program only *after* it loads into the kernel. Documented blind spot (Datadog, "detection primitives for
eBPF rootkits"): a rootkit using `bpf_override_return` can hide its own programs from `bpftool prog show`
*enumeration*; fetching by explicit id (`prog show id N`) can expose the gap (the VM `--bpftool` mode
checks both axes: `ENUMERABLE` and `HELPER ...`).

| Case | Flagged helper | bpftool outcome (WSL2 kernel 6.6) |
|------|----------------|-----------------|
| `write-user-test` | `bpf_probe_write_user` | LOADED; `call bpf_probe_write_user` + `bpf_get_current_comm` visible in xlated dump |
| `read-user-trace` | `bpf_probe_read_user[_str]` | LOADED; both read helpers visible |
| `proc-metrics` | `bpf_get_current_comm` | LOADED; `bpf_get_current_pid_tgid` + `bpf_get_current_comm` visible |
| `error-injection` | `bpf_override_return` | LOAD FAILED: `unknown func bpf_override_return#58` (kernel lacks `CONFIG_BPF_KPROBE_OVERRIDE`) |
| `self-watchdog` | `bpf_send_signal` | LOAD FAILED: libbpf cannot guess program type for section `perf_event/watchdog_tick` (tooling issue) |

*Finding:* bpftool surfaces the flagged helper by name for the three that load, matching `ebpfkit-monitor`,
but it is blind to anything that fails to load on the analyst's kernel; on-disk ELF parsing flagged all five.
Load-dependent inspection is strictly weaker than static ELF parsing.

**Tracee (behavioral).** Correlates eBPF-load events with the perf events a program attaches to; a different
class from the helper scanners (static-helper evasion does not claim to beat it). Loading `write-user-test`
mid-capture made Tracee's raw `security_bpf` event fire ~80 times, the benign load among them. *Finding:*
`security_bpf` is a raw LSM hook on every `bpf()` syscall, so at event level it cannot tell benign from
malicious; discrimination lives in named signatures (e.g. `pamspy`/anti-debug detections), and **none of the
five benign cases tripped one** (behavioral verdict: not flagged, vs. the static scanners flagging all five).
Operational notes from that era: Tracee needed `/etc/os-release` mounted as `os-release-host` and the sample
loaded only after the `started tracee` log line; the WSL2 kernel exposed BTF so no BTFHUB blob was needed.
Caveat: the benign cases are static fixtures, so Tracee's behavioral signal is limited without real
attach points. Reference: <https://www.aquasec.com/blog/detecting-ebpf-malware-with-tracee/>.
