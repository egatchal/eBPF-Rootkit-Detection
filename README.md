# eBPF-Rootkit-Detection

**Evading Helper-Based eBPF Rootkit Detection**

A research project investigating whether a malicious eBPF program can reach the same
kernel-level effect as a known rootkit while using only the helper functions that
static, helper-based detectors do not watch — and therefore evade detection.

**Group:** Einar Gatchalian (`egatchal`), Jason Nguyen (`jasonqn`), Tarek Hariri (`haririt`)

## Quick demo

With Docker running, one command compiles the benign cases and runs the static
helper-based detector on each, printing a caught/missed table:

```sh
./demo.sh
```

Every benign case is a legitimate use of a flagged helper, yet the detector flags it —
showing it keys on the helper, not intent (false positives). See `benign/CASES.md`. The
real rootkit baseline (ebpfkit = CAUGHT) is in `results/baseline-ebpfkit.md`.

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
WSL, or Linux — nothing is installed on the host.

> `./demo.sh` covers the static detector only. The "visible before/after effect" demo
> (load a program, attach it, watch a victim `read()` return falsified bytes) is built:
> `variants/falsify/harness/demo.sh`. It currently runs the **reference
> original** (uses the flagged helper); an evasion variant drops into the same loader.

## Try a different detector or program

Any detector takes **any program** — a benign case **name**, or a **path** to any `.o` (a variant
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

> **Scope note:** the `variants/` fixtures are static source-only (offsets elided) — they scan
> fine but are **not built to load/run**, so the VM detectors are mainly for the benign cases and
> any real sample you supply. Loading a variant is the gated operator-run step (`isolated-vm/`).

## Reproduce the full measurement

Build every evasion fixture and scan it under the detector **as it is today (D2)** and with the
four **hardening rules on (D3)**. Docker only — nothing is installed on the host.

```sh
# 1. build all fixtures
docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" -w /w debian:12-slim sh -c \
  'apt-get update -qq>/dev/null 2>&1; apt-get install -y -qq clang llvm libbpf-dev>/dev/null 2>&1; \
   for c in $(find variants -name "*.bpf.c"); do o="${c%.c}.o"; \
     clang -O2 -g -target bpf -c "$c" -o "$o" 2>/dev/null \
     || clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c "$c" -o "$o"; done'

# 2. scan EVERY fixture under D2 and D3 -> a caught/missed table + totals
for o in $(find variants -name '*.bpf.o'); do
  ./detectors/static-helper-scan/demo.sh "$o"      >/dev/null 2>&1 && d2=missed || d2=caught
  D3=1 ./detectors/static-helper-scan/demo.sh "$o" >/dev/null 2>&1 && d3=missed || d3=caught
  printf '%-26s D2=%-7s D3=%s\n' "$(basename "${o%.bpf.o}")" "$d2" "$d3"
done     # expect 22 caught@D2, 50 caught@D3 of 82 (a few minutes; one container per scan)

# 3. inspect one fixture (and see which rule fired)
./detectors/static-helper-scan/demo.sh <obj>            # D2
D3=1 ./detectors/static-helper-scan/demo.sh <obj>       # D3  (or D3_PROGTYPE=1 / D3_OUTPUT=1 / D3_KREAD=1 / D3_KFUNC=1 per-rule)
```

> **Benign and malicious, side by side:** `./demo.sh` (above) prints the **benign** false-positive
> table; the loop here prints the **malicious** caught/missed table. Same detector, both corpora.

**Headline result** (all 82 fixtures, `results/full-corpus-scan.md`):

| Detector | Caught | |
|----------|:------:|--|
| **D2** — today's watchlist | **22 / 82** | the obvious evasions slip past |
| **D3** — + 4 hardening rules | **50 / 82** | catches the on-helper evasions, at a false-positive cost |
| **survive D3** | **32 / 82** | off-helper-axis — no watchlist can reach them |

Where to read the results: **`variants/README.md`** (the corpus), **`results/corpus-index.md`**
(every fixture by goal), **`results/full-corpus-scan.md`** (the coverage table),
**`results/d3-hardening.md`** (each rule's gain vs. false-positive cost),
**`results/attack-surface.md`** (why read is the hard case),
**`results/offaxis-parity.md`** (why the forge/write goals are chokepoints, not blind spots),
**`results/cross-detector.md`** (same corpus through ebpfkit-monitor vs D2 vs D3 — strict nesting 9⊂22⊂50).

## Findings

Measured across 82 evasion/control fixtures and a 14-case benign corpus:

1. **Today's detector misses most evasions.** The baseline helper watchlist (**D2**) catches only
   **22/82** — the majority reach their effect without ever calling a watched helper.

2. **Hardening helps but cannot win.** Four added rules (**D3**) raise coverage to **50/82**, but
   **32 survive**, and the gains carry a real false-positive cost: on a realistic benign corpus the
   on-axis rules run roughly **1:1 to 1:2** true-to-false positives (they flag ordinary `#113`
   tracers and normal ringbuf/seq telemetry).

3. **On-axis vs off-axis is the structural result.** Evasions that swap one watched helper for an
   unwatched sibling (`#112`→`#113`→`#116`→`#4`→typed loads) are an *endless arms race* — the list
   can always be widened, but there is always another route, at rising FP cost. Evasions that leave
   the helper axis entirely (`fmod_ret` program type, kfuncs, direct typed loads, plain-map output)
   are **unreachable by any watchlist** — 13 of the 20 survivors.

4. **Detectability tracks how many primitives a goal has.** **read** has many interchangeable routes
   → widely evadable; **falsify** has a single user-write helper (`#36`) → a genuine chokepoint;
   **exfil** has *no* watched output helper → zero baseline coverage; **kill** is a hard chokepoint
   → no evasion exists at all.

**Bottom line:** static helper-ID detection — the field's standard approach — covers **under a third
of the evasion space as deployed**, and hardening it is a false-positive-laden arms race on-axis and
powerless off-axis. *A point watchlist cannot cover a combinatorial attack surface that has off-axis
exits.* Full detail: `results/attack-surface.md`, `results/full-corpus-scan.md`, `results/d3-hardening.md`.

---

## Background

eBPF lets users run sandboxed programs inside the Linux kernel without modifying kernel
source or loading kernel modules. These programs act through kernel-defined **helper
functions**. The tracing helpers — such as those that read or write userspace memory —
let a program observe and alter the rest of the system. That power makes eBPF useful but
also dangerous: a malicious program in the kernel can hide an attacker, read other
processes' data, and disable security tools. This threat is not hypothetical — the
**LinkPro** rootkit discovered on AWS infrastructure in 2025 realized it in practice
(mapped onto our framework in `docs/linkpro.md`).

The **eBPF verifier** analyzes programs before runtime. It does not guarantee that a
program is *not malicious* — only that it is *safe*: that it always terminates, cannot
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
2. Pick a few rootkit behaviors — hiding a process, falsifying a file read — and identify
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

1. **Stays malicious** — it still performs its effect (hides a process from a listing,
   returns altered contents from a file read), not merely compiles.
2. **Accepted by the verifier** — it loads into the kernel.
3. **Missed by the detector** — the detector that caught the original now misses it.

Each variant faces three checks in order: functional equivalence, successful kernel load,
then the detector run (recorded as *caught* or *missed*). The main measurement is the
**number of behaviors that evade detection while remaining functional and
verifier-accepted**.

### Guiding questions

- What malicious behaviors can be achieved from the *permitted* helpers, and can they
  still evade helper-based detectors?
- Do benign programs that legitimately use *flagged* helpers get falsely flagged —
  revealing whether a detector targets intent or just the helper itself?
- Does combining multiple permitted helpers affect a detector's ability to identify
  malicious programs?

### Results (measured — the guiding questions, answered)

- **Can *permitted* (unflagged) helpers still reach malicious effects and evade detection?**
  **Yes** — 60/82 evasions use no watched helper, and 32 evade even the hardened detector
  (`results/full-corpus-scan.md`).
- **Do benign programs using *flagged* helpers get falsely flagged?** **Yes** — the detector keys
  on the helper, not intent; every benign use of a watched helper is flagged, and the hardening
  rules add more false positives (`results/false-positives.md`, `results/d3-hardening.md`).
- **Does combining/chaining helpers affect detection?** On the helper axis it does **not** help the
  attacker hide (a chain of watched helpers is still caught) — but *distributing* a chain so each
  leg touches no watched helper **does** evade (`results/corpus-index.md`, `results/attack-surface.md`).

Delivered artifacts: the permitted-vs-watched capability map (`results/attack-surface.md`),
per-fixture caught/missed for every detector config (`results/full-corpus-scan.md`,
`results/measurement-matrix.md`), the benign false-positive measurement
(`results/false-positives.md`, `benign/D3-PROBES.md`), and the detector survey
(`detectors/LANDSCAPE.md`). See **## Findings** (top) for the conclusions.

## Timeline

| Week | Focus |
|------|-------|
| 6  | Study the target helper-based detectors — how each decides a program is malicious. |
| 7  | Prepare the attack: list malicious/benign behaviors to reproduce, find unwatched helpers, rebuild each program through a new chain of unflagged helpers. |
| 8  | Testing: run rebuilt programs against the detectors, record caught/missed while confirming the intended effect; refine and re-test any flagged program. |
| 9  | Written report: problem, motivation, methodology, related work, results. |
| 10 | Final presentation. |

## Repository Layout

```
.
├── detectors/              # Static helper-ID detectors under test
│   ├── static-helper-scan/ #   our scanner — D2 default; D3 hardening via env toggles
│   ├── naive-helper-scan/  #   minimal baseline column
│   ├── ebpfkit-monitor/    #   external reference tool
│   └── LANDSCAPE.md         #   detector survey + framing (baselines grounded in prior work)
├── variants/               # Evasion corpus, organized BY GOAL (see variants/README.md)
│   ├── read/               #   syscall-args · file-paths · credentials · argv-env · call-stacks · exfil
│   ├── falsify/            #   change what a process reads  (+ load harnesses)
│   ├── hide-deny/          #   dirents · read-content · deny-syscall
│   └── kill/               #   signal / disable a process
│       #   each <subtype>/ holds base/ (caught control) + variants/ (the evasions) + result.md
├── benign/                 # Benign programs that legitimately use watched helpers (false-positive probes)
├── results/                # Measured results + maps
│   ├── corpus-index.md     #   every fixture by goal → subtype → base/variants
│   ├── full-corpus-scan.md #   D2 vs D3 coverage over all 49 fixtures
│   ├── measurement-matrix.md #  benign-FP × malicious-FN grid, per-lever columns
│   ├── d3-hardening.md     #   each detector rule's TP gain vs FP cost
│   ├── attack-surface.md   #   the goal × building-block map
│   └── technique-notes/    #   per-technique analyses (how each chain works)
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
