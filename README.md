# eBPF-Rootkit-Detection

**Evading Helper-Based eBPF Rootkit Detection**

A research project investigating whether a malicious eBPF program can reach the same
kernel-level effect as a known rootkit while using only the helper functions that
static, helper-based detectors do not watch, and therefore evade detection.

**Group:** Einar Gatchalian (`egatchal`), Jason Nguyen (`jasonqn`), Tarek Hariri (`haririt`)

## Run it (out of the box)

### Requirements

- **Docker**, installed and running — [get Docker](https://docs.docker.com/get-docker/). Nothing
  else is installed on your host; every tool runs in a container. Plus `git` to clone and a bash
  shell (on Windows, use **Git Bash** or **WSL2**).
- **KVM** — needed **only** to run the in-kernel detectors (the `--vm` targets: `loadtime`,
  `bpftool`, `tracee`). **Every figure and table in the paper reproduces without it**, so skip this
  unless you want to re-measure the in-kernel axis. To get it:
  - **Check** it reaches Docker: `docker run --rm --device /dev/kvm alpine ls -l /dev/kvm` — a
    `/dev/kvm` device line means you are ready.
  - **Linux:** enable VT-x / AMD-V in the BIOS, then `sudo usermod -aG kvm $USER` and log back in.
  - **Windows:** use Docker Desktop's **WSL2 backend** (nested virtualization provides `/dev/kvm`);
    run commands from Git Bash or WSL2.
  - **macOS: not available** — Docker Desktop exposes no `/dev/kvm`; run the `--vm` targets on a
    Linux host or WSL2 instead.
  - Full per-OS steps and troubleshooting: [Enabling KVM](REPRODUCE.md#enabling-kvm).

```sh
git clone https://github.com/egatchal/eBPF-Rootkit-Detection
cd eBPF-Rootkit-Detection
./reproduce.sh all        # regenerate every table + figure from the committed measurements
./reproduce.sh help       # list every target
```

`all` replays the committed measurements into the paper's table (`results/attack-labels.csv`) and
figures (`figures/out/`). To **re-measure from scratch** — actually re-run the detectors over the
inputs — use the targets below, then `./reproduce.sh all` rebuilds the outputs from your fresh run.

**Measure any input set against the detectors:**

| Measure… | Static axis — any OS (Docker) | + in-kernel axis — Linux/WSL2 + KVM |
|----------|-------------------------------|-------------------------------------|
| **Variants** — the 62 attacks (true positives) | `./reproduce.sh measure` | `./reproduce.sh measure --vm` |
| **Benign** — 85 real tools (false positives) | `./reproduce.sh benign-matrix` | `./reproduce.sh benign-matrix --vm` |
| **Rootkits** — 6 real (positive controls) | `./reproduce.sh rootkit-baselines`<br>`./reproduce.sh ebpfkit-baseline` | loadable ones via `measure --vm` |
| **Everything, then rebuild outputs** | `./reproduce.sh all` *(replay)* | `./reproduce.sh all --vm` *(full re-measure)* |

**Browse the programs themselves:**

| Input set | Where the source lives | Index to read |
|-----------|------------------------|----------------|
| **Variants** (the 62 attacks) | [`variants/`](variants/) — `.bpf.c` organized by goal (`read/ falsify/ hide-deny/ kill/`), each with a `base/` control and `variants/` evasions | [`results/corpus-index.md`](results/corpus-index.md) |
| **Benign** (85 tools) | [`benign/`](benign/) — `.bpf.c` grouped by the watched helper each legitimately uses | [`benign/CASES.md`](benign/CASES.md) |
| **Rootkits** (6 real) | [`rootkits/`](rootkits/) — build scripts + notes per rootkit (the compiled objects themselves are gitignored, built or dropped into `mal/`) | [`results/baseline-rootkits.md`](results/baseline-rootkits.md) |

**One program through one detector** — a benign case by name, or any `.o` path (a variant, a rootkit,
or your own object):

```sh
./reproduce.sh detector <static-scan|ebpfkit-monitor|bpftool|tracee|loadtime> <case-or-path.o>
./reproduce.sh scan <path.o>     # ebpfkit-monitor at all four watchlists at once
```

The `--vm` targets need KVM (see [Requirements](#requirements) above); on macOS the static axis
still runs fully, so only the in-kernel columns require a Linux/WSL2 host. Full per-OS matrix:
[`REPRODUCE.md`](REPRODUCE.md); deeper walkthrough (watchlists, where to read results):
[Reproduce the full measurement](#reproduce-the-full-measurement) below.

## Quick demo

With Docker running, one command compiles the benign cases and runs the static
helper-based detector on each, printing a caught/missed table:

```sh
./demo.sh
```

Every benign case is a legitimate use of a flagged helper, yet the detector flags it,
showing it keys on the helper, not intent (false positives). See `benign/CASES.md`. The
real rootkit baselines (ebpfkit, bad-bpf, TripleCross, hide_ebpf, boopkit = CAUGHT) are in
`results/baseline-rootkits.md`.

To run **any detector against any program** (benign case name or a `.o` path) with one
uniform caught/missed verdict:

```sh
./isolated-vm/test.sh <static-scan|ebpfkit-monitor|bpftool|tracee|loadtime> <case|path.o>
```

For the benign matrix in one command (`--vm` adds the VM detectors):

```sh
./run-detectors.sh              # static-scan + ebpfkit-monitor x 5 benign cases (Docker, fast)
./run-detectors.sh --vm         # also bpftool/tracee/loadtime (a fresh VM boot each)
```

It regenerates the table in `benign/CASES.md` from scratch. Runs in Docker from Git-Bash,
WSL, or Linux, nothing is installed on the host.

> `./demo.sh` covers the static detector only. The "visible before/after effect" demo
> (load a program, attach it, watch a victim `read()` return falsified bytes) is built:
> `variants/falsify/harness/demo.sh`. It currently runs the **reference
> original** (uses the flagged helper); an evasion variant drops into the same loader.

## Try a different detector or program

Any detector takes **any program**: a benign case **name**, or a **path** to any `.o` (a variant
under `variants/`, a rootkit sample, or your own).

| Detector | Kind | Needs | How to run |
|----------|------|-------|-----------|
| `static-scan` | static ELF helper scan (ours; D2 default, D3 via env) | Docker | `./detectors/static-helper-scan/demo.sh <obj>` |
| `naive-helper-scan` | minimal baseline | Docker | `./detectors/naive-helper-scan/demo.sh <obj>` |
| `ebpfkit-monitor` | external static tool | Docker | via `test.sh` (below) |
| `bpftool` | load-time inspection | **VM (KVM)** | via `test.sh` / `isolated-vm/demo.sh` |
| `tracee` | runtime behavioral | **VM (KVM)** | via `test.sh` / `isolated-vm/demo.sh` |
| `loadtime` | load-time helper-ID monitor | **VM (KVM)** | via `test.sh` / `isolated-vm/demo.sh` |

**One detector × one program** (uniform `caught`/`missed` verdict; the Docker detectors are fast):

```sh
./isolated-vm/test.sh static-scan      write-user-test                              # a benign case by name
./isolated-vm/test.sh ebpfkit-monitor  variants/read/credentials/variants/cred_walk.bpf.o   # any .o by path
```

**Running on the VM** (`bpftool` / `tracee` / `loadtime` boot a disposable Ubuntu 24.04 / kernel-6.8
guest under QEMU/KVM, run the program, and discard the guest):

```sh
./isolated-vm/test.sh loadtime <path.o>                # uniform verdict via the VM
./isolated-vm/demo.sh --loadtime --obj <path.o>        # or drive a VM detector directly
./isolated-vm/demo.sh --tracee   --obj <path.o>        #   (--bpftool / --tracee / --loadtime)
./isolated-vm/demo.sh --all                            # smoke → bpftool → tracee → loadtime
```

The VM detectors need **KVM available to Docker** (nested virtualization; no software fallback).
Full prerequisites, the Git-Bash `MSYS_NO_PATHCONV=1` note, and details: **`isolated-vm/README.md`**.

> **Scope note:** the `variants/` samples are static source-only (offsets elided), they scan
> fine but are **not built to load/run**, so the VM detectors are mainly for the benign cases and
> any real sample you supply. Loading a variant is the gated operator-run step (`isolated-vm/`).

## Reproduce the full measurement

The paper's numbers are regenerated with one driver, Docker only, nothing installed on the host.
Full requirements and the cross-platform (Linux / macOS / Windows) guide are in
[`REPRODUCE.md`](REPRODUCE.md):

```sh
./reproduce.sh attack-labels    # rebuild results/attack-labels.csv and print the validation totals
./reproduce.sh figures          # render every figure from that table into figures/out/
./reproduce.sh help             # list every target
```

`attack-labels.csv` is the canonical per-attack table (62 attacks, one row each, with the verdict
under each watchlist). See `results/README.md` for the full reader's guide.

### The four watchlists (base → V1 → V2 → V3)

The paper measures **one tool, `ebpfkit-monitor`, run at four widening watchlists** — not four
separate versions of the tool. The watchlists are four *nested* helper sets, so a single scan
runs the parser once and applies all four to that same parse, printing a `clean`/`FLAGGED`
verdict at each width:

```sh
./reproduce.sh scan <path.o>    # one object → its verdict at base, V1, V2, and V3 in one run
```

So you never *select* a watchlist — you read the column you care about. Only *what counts as
dangerous* changes between widths, never how the bytecode is parsed. The four helper sets are
defined in [`detectors/ebpfkit-tiers/tiers.sh`](detectors/ebpfkit-tiers/tiers.sh); edit the lists
there to change what a watchlist flags. `./reproduce.sh measure` re-applies all four across the
whole corpus into `results/ebpfkit-tiers-persample.tsv`.

**Headline result** (62 execution-verified attacks, `results/ebpfkit-tiers.md`):

| Watchlist | What it adds | Attacks caught | Benign flagged (of 85) |
|-----------|--------------|:--------------:|:----------------------:|
| **base** | ebpfkit as published (2 helpers) | **9 / 62** (15%) | 0 (0%) |
| **V1** | + core dangerous helpers | **17 / 62** (27%) | 6% |
| **V2** | + output / kernel-read / net helpers | **34 / 62** (55%) | 61% |
| **V3** | + program-type / attach context | **39 / 62** (63%) | 61% |

The two in-VM detectors (load-time and bpftool) sit at the base watchlist, 9 each. **23 of 62
attacks evade the widest watchlist, and 12 of those are caught by no watchlist at any width.**

### How the re-measurement targets work (static vs. in-kernel)

The targets in [Run it](#run-it-out-of-the-box) fall into two axes, and it helps to know why they
differ:

- **Static axis — any OS.** `ebpfkit-monitor` reads the on-disk ELF, so `measure`, `benign-matrix`,
  `rootkit-baselines`, and `scan` run anywhere Docker runs. `measure` first builds every variant
  object (they are gitignored, so a fresh clone compiles them in Docker) and then scans each at
  base/V1/V2/V3, rewriting `results/ebpfkit-tiers-persample.tsv`.
- **In-kernel axis — KVM.** The **load-time** and **bpftool** detectors read inside a real kernel:
  each `--vm` run boots a disposable Ubuntu 24.04 / kernel-6.8 guest under QEMU/KVM, loads the
  object, reads the verdict, and discards the guest. These need `/dev/kvm` (Linux or WSL2, not
  macOS) — see [Enabling KVM](REPRODUCE.md#enabling-kvm). Because the constructed variants are
  static source-only by design, the in-kernel columns are exercised mainly on the loadable rootkit
  baselines and any real object you supply, which is why the paper's load-time / bpftool numbers
  (9 each) equal the `base` watchlist.

Recorded references: benign detail in [`benign/CASES.md`](benign/CASES.md), the rootkit table in
[`results/baseline-rootkits.md`](results/baseline-rootkits.md), VM harness details in
[`isolated-vm/README.md`](isolated-vm/README.md). (`ebpfkit-baseline` needs the operator-supplied
ebpfkit object dropped in `mal/ebpfkit/` — see [`rootkits/README.md`](rootkits/README.md); the other
rootkits build from source.)

Where to read the results: **`results/README.md`** (the guide), **`results/ebpfkit-tiers.md`** (the
four-watchlist coverage and the false-positive cost), **`results/deed-positive-corpus.md`** (how the
62 attacks are defined), **`results/corpus-index.md`** (every sample by goal),
**`results/attack-surface.md`** (why read is the hard case), **`results/baseline-rootkits.md`** (the
real rootkits as positive controls).

> **Per-object static scan (secondary).** The in-repo scanner verdicts any single object without a
> VM. Use it to inspect one sample:
>
> ```sh
> ./detectors/static-helper-scan/demo.sh <obj>      # baseline watchlist
> D3=1 ./detectors/static-helper-scan/demo.sh <obj>  # with the hardening rules on
> ```

## Findings

Measured across 62 execution-verified attacks and an 85-program benign set:

1. **Today's detector misses most evasions.** The as-published watchlist (**base**) catches only
   **9/62**: the majority reach their effect without ever calling a watched helper.

2. **Widening the watchlist helps but cannot win.** Widening to V3 raises coverage to **39/62**, but
   **23 still evade**, and the gains carry a real false-positive cost: the step to V2 lifts benign
   false positives from 6% to **61%** of 85 ordinary tracing tools, because output, kernel-read, and
   network helpers are ubiquitous in benign observability.

3. **Twelve attacks are caught by no watchlist at any width.** Evasions that swap one watched helper
   for an unwatched sibling (`#112` to `#113` to `#116` to `#4` to typed loads) can be chased by a
   wider list, at rising false-positive cost. Evasions that leave the helper axis entirely
   (`fmod_ret` program type, kfuncs by name, direct typed loads, plain-map output, a packet drop by
   return code) are **reachable by no watchlist**: 12 of the 23 that evade the widest list.

4. **Detectability tracks how many primitives a goal has.** **read** has many interchangeable routes
   and is widely evadable (17 of 33 evade the widest list). **forge a return** and **kill** are near
   chokepoints (1 of 13 and 0 of 4 evade). **network tamper** splits evenly (4 of 8 evade). The
   capability with the most routes is the one the detector covers worst.

**Bottom line:** static helper-ID detection, the field's standard approach, covers well under
two-thirds of this attack set at the widest watchlist, and getting there flags most benign tracers.
A watchlist keyed on which helpers a program calls cannot cover an attack surface that has routes off
that axis. Full detail: `results/ebpfkit-tiers.md`, `results/attack-surface.md`,
`results/deed-positive-corpus.md`.

---

## Background

eBPF lets users run sandboxed programs inside the Linux kernel without modifying kernel
source or loading kernel modules. These programs act through kernel-defined **helper
functions**. The tracing helpers, such as those that read or write userspace memory,
let a program observe and alter the rest of the system. That power makes eBPF useful but
also dangerous: a malicious program in the kernel can hide an attacker, read other
processes' data, and disable security tools. This threat is not hypothetical, the
**LinkPro** rootkit discovered on AWS infrastructure in 2025 realized it in practice
(mapped onto our framework in `docs/linkpro.md`).

The **eBPF verifier** analyzes programs before runtime. It does not guarantee that a
program is *not malicious*, only that it is *safe*: that it always terminates, cannot
read arbitrary memory, cannot access memory outside packet bounds, and so on. Once
verified, a program runs freely, which makes the verifier a single point of failure for
safety. A verified-but-malicious program can then abuse helpers against other processes
or the kernel.

Defenders respond with **detectors** that flag the helpers tied to known attacks. Many
such detectors and plugins exist. Their common weakness: they rely on a defender
identifying a malicious use-case of a helper and building a custom response to it. Until
a defender can anticipate every malicious use of the 200+ core helpers and build as many
detectors, gaps remain.

## Research Goal

We test the robustness of helper-based eBPF rootkit detection by building
**functionally-equivalent variants** of known rootkits that avoid the helpers detectors
rely on.

1. Run existing helper-based detectors on known rootkits (e.g. `ebpfkit`, `TripleCross`)
   to establish a baseline and confirm they are flagged.
2. Pick a few rootkit behaviors, hiding a process, falsifying a file read, and identify
   the flagged helper each one depends on.
3. Rewrite each program to reach the same kernel-level effect using only **unflagged**
   helpers.

Every variant must do two things at once: **pass the verifier** and **preserve the
original effect**.

### How this differs from prior work

- Current detectors are tested only against rootkits that use flagged helpers openly.
- Prior eBPF evasion has targeted *behavioral* detectors that watch a program as it runs.

Neither tests whether a rootkit can keep its effect while avoiding flagged helpers and
still pass a **static, helper-based** detector. That is the question our variants answer.

## Evaluation

A successful evasion must satisfy three requirements:

1. **Stays malicious**: it still performs its effect (hides a process from a listing,
   returns altered contents from a file read), not merely compiles.
2. **Accepted by the verifier**: it loads into the kernel.
3. **Missed by the detector**: the detector that caught the original now misses it.

Each variant faces three checks in order: functional equivalence, successful kernel load,
then the detector run (recorded as *caught* or *missed*). The main measurement is the
**number of behaviors that evade detection while remaining functional and
verifier-accepted**.

### Guiding questions

- What malicious behaviors can be achieved from the *permitted* helpers, and can they
  still evade helper-based detectors?
- Do benign programs that legitimately use *flagged* helpers get falsely flagged,
  revealing whether a detector targets intent or just the helper itself?
- Does combining multiple permitted helpers affect a detector's ability to identify
  malicious programs?

### Results (measured, the guiding questions, answered)

- **Can *permitted* (unflagged) helpers still reach malicious effects and evade detection?**
  **Yes**: the as-published watchlist catches only 9 of 62 attacks, and 23 evade even the widest
  watchlist (`results/ebpfkit-tiers.md`).
- **Do benign programs using *flagged* helpers get falsely flagged?** **Yes**: the detector keys
  on the helper, not intent, so every benign use of a watched helper is flagged, and widening the
  watchlist to V2 flags 61% of 85 benign tracers (`results/ebpfkit-tiers.md`, `benign/CASES.md`).
- **Does combining/chaining helpers affect detection?** On the helper axis it does **not** help the
  attacker hide (a chain of watched helpers is still caught, and a whole-object scan flags a chain
  whenever any leg uses a watched helper), but a chain where no leg touches a watched helper **does**
  evade (`results/corpus-index.md`, `results/attack-surface.md`).

Delivered artifacts: the canonical per-attack table (`results/attack-labels.csv`), the four-watchlist
coverage and false-positive measurement (`results/ebpfkit-tiers.md`), the attack-set definition
(`results/deed-positive-corpus.md`), the capability map (`results/attack-surface.md`), the real
rootkit baselines (`results/baseline-rootkits.md`), and the detector survey
(`detectors/LANDSCAPE.md`). See **## Findings** (top) for the conclusions.

## Timeline

| Week | Focus |
|------|-------|
| 6  | Study the target helper-based detectors, how each decides a program is malicious. |
| 7  | Prepare the attack: list malicious/benign behaviors to reproduce, find unwatched helpers, rebuild each program through a new chain of unflagged helpers. |
| 8  | Testing: run rebuilt programs against the detectors, record caught/missed while confirming the intended effect; refine and re-test any flagged program. |
| 9  | Written report: problem, motivation, methodology, related work, results. |
| 10 | Final presentation. |

## Repository Layout

```
.
├── detectors/              # Static helper-ID detectors under test
│   ├── static-helper-scan/ #   our scanner, D2 default; D3 hardening via env toggles
│   ├── naive-helper-scan/  #   minimal baseline column
│   ├── ebpfkit-monitor/    #   external reference tool
│   └── LANDSCAPE.md         #   detector survey + framing (baselines grounded in prior work)
├── variants/               # Evasion benchmark, organized BY GOAL (see variants/README.md)
│   ├── read/               #   syscall-args · file-paths · credentials · argv-env · call-stacks · exfil
│   ├── falsify/            #   change what a process reads  (+ load harnesses)
│   ├── hide-deny/          #   dirents · read-content · deny-syscall
│   └── kill/               #   signal / disable a process
│       #   each <subtype>/ holds base/ (caught control) + variants/ (the evasions) + result.md
├── benign/                 # Benign programs that legitimately use watched helpers (false-positive probes)
├── results/                # Measured results + maps (see results/README.md)
│   ├── attack-labels.csv   #   the canonical per-attack verdict table (62 attacks)
│   ├── ebpfkit-tiers.md    #   four-watchlist coverage + benign false-positive cost
│   ├── deed-positive-corpus.md # how the 62 execution-verified attacks are defined
│   ├── baseline-rootkits.md #  real rootkits as positive controls
│   ├── corpus-index.md     #   every sample by goal → subtype → base/variants
│   ├── attack-surface.md   #   the goal × building-block map
│   ├── technique-notes/    #   per-technique analyses (how each chain works)
│   └── archive/            #   earlier snapshots, kept for provenance
├── rootkits/               # Known rootkits used as baselines (ebpfkit, TripleCross, ...)
├── isolated-vm/            # Gated load/run harness (bpftool / tracee / loadtime)
├── docs/                   # Report, methodology, notes
└── CONTRIBUTING.md         # How to add a program (row) or a detector (column)
```

To add your own eBPF program or wire in another detector, see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## References

1. N. Zaidenberg, M. Kiperberg, E. Menachi, and A. Eitani, "Detecting eBPF rootkits using virtualization and memory forensics," *ICISSP*, 2024, pp. 254–261.
2. Datadog Security Labs, "Detection primitives for eBPF rootkits," <https://securitylabs.datadoghq.com/articles/detection-primitives-for-ebpf-rootkits/>, 2025.
3. G. Fournier, "ebpfkit-monitor," <https://github.com/Gui774ume/ebpfkit-monitor>, 2021.
4. A. Fortuna, "eBPF rootkits and the Volatility blind spot in Linux memory forensics," <https://andreafortuna.org/2026/05/27/ebpf-rootkits/>, 2026.
5. T. Letailleur, "LinkPro: eBPF rootkit analysis," <https://www.synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis>, 2025.
6. F. Pierazzi, F. Pendlebury, J. Cortellazzi, and L. Cavallaro, "Intriguing properties of adversarial ML attacks in the problem space," *IEEE S&P*, 2020, pp. 1332–1349.
7. H.-W. Hung and A. Amiri Sani, "BRF: eBPF runtime fuzzer," arXiv:2305.08782, 2023.
8. Google, "Introducing a new way to buzz for eBPF vulnerabilities," <https://security.googleblog.com/2023/05/introducing-new-way-to-buzz-for-ebpf.html>, 2023.
9. Y. Takabayashi and M. Mambo, "Proposal of an eBPF-based evasion method against Linux fileless malware detection and its countermeasures," *CSS*, IPSJ, 2024, pp. 1156–1163 (in Japanese).
10. M. Sánchez Bajo, "TripleCross: A Linux eBPF rootkit," <https://github.com/h3xduck/TripleCross>, 2022.
11. G. Fournier, "ebpfkit," <https://github.com/CKLinuxProject/ebpfkit>, 2021.

---

## Ethics & Scope

This is academic security research conducted for a course project. The goal is
**defensive**: to expose blind spots in static, helper-based eBPF rootkit detection so
that detectors can be improved. All work is performed in controlled, isolated
environments against rootkit samples that are already public.
