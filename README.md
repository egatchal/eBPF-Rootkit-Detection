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
> `variants/falsify-file-read/harness/demo.sh`. It currently runs the **reference
> original** (uses the flagged helper); an evasion variant drops into the same loader.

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

### Planned results

- A table of permitted vs. restricted helper functions and the capabilities each provides
  that an attacker could exploit.
- Which malicious programs each detector classified as safe or unsafe.
- Whether benign programs using the same helpers were falsely flagged.
- Whether detectors still recognize malice when multiple permitted helpers are combined.

## Timeline

| Week | Focus |
|------|-------|
| 6  | Study the target helper-based detectors — how each decides a program is malicious. |
| 7  | Prepare the attack: list malicious/benign behaviors to reproduce, find unwatched helpers, rebuild each program through a new chain of unflagged helpers. |
| 8  | Testing: run rebuilt programs against the detectors, record caught/missed while confirming the intended effect; refine and re-test any flagged program. |
| 9  | Written report: problem, motivation, methodology, related work, results. |
| 10 | Final presentation. |

## Repository Layout

> This project is in its early stages. Structure below is the intended layout and will
> be filled in as the work progresses.

```
.
├── detectors/    # Helper-based detectors under test (and notes on how each decides)
├── rootkits/     # Known rootkits used as baselines (ebpfkit, TripleCross, ...)
├── variants/     # Functionally-equivalent rewrites using only unflagged helpers
├── benign/       # Benign programs that legitimately use flagged helpers
├── results/      # Baseline and evasion results, helper tables
└── docs/         # Report, methodology, notes
```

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
