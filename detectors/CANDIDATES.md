# Candidate detectors — static / helper-based (and nearby)

Survey of detectors we could add to the study, focused on the thesis target: **static,
helper-based** detection (decide a program is malicious from the helpers it calls, ideally
before/without running it). Each entry notes its **class**, whether it needs the live VM, and a
grounded **effort-to-add** estimate. Reality check from the survey: *pure* static helper-based
rootkit detectors barely exist as tools — `ebpfkit-monitor` is close to one-of-a-kind; most
defensive eBPF tooling is runtime/behavioral or load-time. That thinness is itself a result.

> **Re-survey 2026-11-25 (web, four queries) — confirmed.** No dedicated tool other than
> `ebpfkit-monitor` statically scans an eBPF ELF for dangerous helpers; the generic "scan the `.o`
> for the helper" is a *technique* (noted in the DEF CON 29 talk; BlackBerry's IDA module is a
> manual aid), not a packaged detector — which is exactly what our `static-helper-scan` implements.
> So **the pure-static-helper class is `ebpfkit-monitor` + a generic ELF scan, and that is the
> whole class.** The newly surfaced real detectors are all *adjacent* classes (load-time
> enforcement, memory forensics) — see #5 and #7 below.
>
> **Authoritative flagged-helper list** — the ControlPlane / Linux Foundation *eBPF Security Threat
> Model* names the security-relevant helpers: `bpf_probe_write_user` (36), `bpf_probe_read_user`,
> `bpf_override_return` (58), `bpf_send_signal`, `bpf_map_get_fd_by_id`. **Done 2026-11-25:**
> `static-helper-scan` widened from 2 helpers (36, 58) to the in-program set 36, 58,
> `bpf_send_signal` (109), `bpf_probe_read_user` (112). (`bpf_map_get_fd_by_id` excluded — a `bpf()`
> syscall command, not an in-program helper.) Measured: `bad-bpf/bpfdos` flips `missed → caught`, at
> a cost of 2 new benign false positives; `writeblocker` and the `fmod_ret` variant stay missed
> (non-helper evasion). Numbers in `../results/false-positives.md`.

## Status — built 2026-11-24

Two candidates from this survey are now built, reviewed, and merged to `main`:

- **#4 Independent static ELF scanner** → `detectors/static-helper-scan/` (pure static, llvm-objdump,
  no VM). Agrees with `ebpfkit-monitor` on helper sets; a self-check (independent `0x85`-opcode
  count) fails closed on parse drift. **Finding:** the **kfunc parser-poison evasion does NOT carry
  over to it** — it enumerates kfuncs and never chokes on `.ksyms`, whereas `ebpfkit-monitor`
  aborts. So that evasion is **specific to ebpfkit-monitor's 2021 parser, not a general static
  blind spot** — it weakens the "operational evasion" claim. Caveat: the scanner enumerates but does
  not *classify* kfuncs as dangerous.
- **#3 Load-time helper-ID monitor** → `isolated-vm/` `--loadtime` (kprobe on
  `check_helper_call.isra.0`, helper id from `insn->imm` at `BPF_PROG_LOAD`; needs the VM).
  **Finding:** feasible on the 6.8 guest — reproduces the Datadog primitive; reports
  `bpf_probe_write_user` for the benign object. **Blind spot:** kfunc calls go through a separate
  `check_kfunc_call` path it does not watch, so a kfunc-based primitive is **invisible** to it (its
  verdict says so via a `COVERAGE:` line). Also only sees loads after it arms.

**The two complementary kfunc blind spots** (static scanner enumerates-but-doesn't-classify; load-time
monitor doesn't-observe) are a useful result for the matrix: neither helper-based detector flags a
kfunc-delivered write primitive as malicious, for different reasons.

Still unbuilt: #5 (memory-forensics classifier, high effort), #6 (disassembly aids), and #7
(KrakenGuard — load-time enforcement, likely cited as related work rather than built).

## Already in the study

| # | Detector | Class | VM? |
|---|----------|-------|-----|
| 1 | `ebpfkit-monitor` (static mode) | pure static, on-disk ELF helper scan | no |
| 2 | `bpftool` (`prog dump xlated`, `prog list` vs `prog show id N`) | load-then-dump helper view + enumeration cross-check | yes |

(Tracee is the runtime/behavioral contrast, not a static helper detector.)

## Candidates to add

### Tier 1 — same helper-based class, high value

**3. Load-time helper-ID monitor** — the Datadog "detection primitives" technique, built ourselves.
- *Class:* helper-based, captured at `BPF_PROG_LOAD` from the kernel's own view (authoritative).
- *How:* a CO-RE eBPF program on `check_helper_call(struct bpf_verifier_env *env, struct bpf_insn
  *insn, int *insn_idx_p)` — the helper id is `insn->imm`, read before the verifier rewrites it.
  Record it per loading program; a userspace loader prints the helper set.
- *Needs the VM* (a live load). Reuses the `isolated-vm/` harness.
- *Why it matters:* it sees what the kernel sees, so it would **catch the kfunc-parser-poison
  variant that beat `ebpfkit-monitor`'s ELF parser** — the strongest helper-based check for the
  matrix.
- **Effort: MEDIUM.** Write + compile a small CO-RE kprobe/fentry, attach, correlate to the loading
  program, parse output. `bpf_insn` is a stable UAPI struct, so reading `imm` is easy via CO-RE.
  *Key unknown:* `check_helper_call` is a static kernel function — it must be attachable (not
  inlined away) on the 6.8 guest. Datadog kprobe it in production, so it's plausible; **verify on
  the guest first** (`bpftool`/`/proc/kallsyms` for the symbol, or a trial attach). If it's not
  attachable, fall back to the `security_bpf_prog` LSM hook (coarser — program-level, not per-helper).

**4. Independent static ELF helper scanner** — a clean-room re-implementation of ebpfkit-monitor's core.
- *Class:* pure static, on-disk. **No VM, no root.**
- *How:* ~100 lines over `cilium/ebpf` (`LoadCollectionSpecFromReader`, walk each program's
  instructions, flag `Jump/Call` that isn't `PseudoCall`, read the helper id from the constant,
  map id→name). Or `llvm-objdump -d` the `.o` and parse `call` targets. Different language/parser
  than ebpfkit-monitor on purpose.
- *Why it matters:* tests whether an evasion **generalizes** or merely exploits ebpfkit-monitor's
  specific 2021 parser (recall: kfunc-parser-poison crashed *that* parser; a second parser may not
  crash, which would weaken the "operational evasion" claim).
- **Effort: LOW.** A few hours; Dockerized like the existing detector. Quickest, purely on-thesis,
  and the recommended first build.

### Tier 2 — helper-based decision, different acquisition, heavier

**5. Memory-forensics helper classifier** — Zaidenberg et al., **ICISSP 2024** (SciTePress [ref 1] / Fortuna [ref 4]).
- *Class:* helper-based, from a kernel **memory image** of the guest. The closest academic cousin to
  our static scanner: it classifies each extracted eBPF program **by its helper set**, and the
  authors even *"revealed a set of helper functions used only by malicious eBPF programs"* — a
  ready-made flagged-helper list to compare against the ControlPlane one.
- *How:* dump guest RAM (QEMU monitor `dump-guest-memory` / `virsh dump`), run Volatility 3 with an
  eBPF plugin that extracts loaded programs and flags them by helper set.
- *Needs the VM* (a memory dump, taken while a program is loaded — ties into the gated live run).
- **Effort: HIGH.** Volatility 3 needs an ISF symbol table for the *exact* guest kernel
  (6.8.0-147), which must be generated from its debug symbols; the paper's plugin may not be
  public/maintained; plus consistent memory capture. Most work of the set — do last. Note the
  "Volatility blind spot" caveat in [ref 4]: this surface catches some evasions and is blind to
  others.

**7. KrakenGuard** — load-time eBPF security manager (USENIX **NSDI '26**, Patel et al.). *(surfaced 2026-11-25)*
- *Class:* **load-time enforcement**, not detection — "the first eBPF security manager that refines
  eBPF's access-control model by applying fine-grained policies for eBPF programs at load time."
- *How:* gates/constrains programs as they load, rather than inspecting the on-disk ELF.
- *Needs the VM* (acts at load). *Relevance here:* the real-world "pre-run gate" our thesis imagines,
  but policy-based (what a program *may* do) rather than helper-signature detection. A good contrast
  point / related work citation; **not** a static helper detector to evade. Repo referenced from the
  paper (`github.com/krakenguard-ebpf`); maintenance/availability unverified.
- **Effort: HIGH** if ever built; more likely cited as related work than added to the matrix.

### Tier 3 — static aids, not automated detectors

**6. Disassembly aids** — BlackBerry's IDA eBPF processor module, Ghidra, `llvm-objdump`.
- *Class:* manual static; surface helper calls + map refs for human inspection.
- **Effort: TRIVIAL** for `llvm-objdump` (already available; good for spot-confirming a variant's
  helper set); IDA/Ghidra are manual, GUI, not automatable into the matrix.

## Out of scope (runtime/behavioral — not static helper detection)

Kernel `dmesg` warning on `bpf_probe_write_user`; Elastic's rule for that message; Red Canary
guidance; Falco/Tetragon-style runtime monitors. Same category as Tracee — noted for completeness.

## Recommended order to add

1. **#4 static ELF scanner** — lowest effort, pure static, no VM, directly tests evasion generality.
2. **#3 load-time helper monitor** — medium effort, reuses the VM, the strongest helper-based check
   (and would catch the kfunc evasion). Verify `check_helper_call` is attachable on the guest first.
3. **#5 memory-forensics classifier** — only if a third, independent-acquisition opinion is wanted;
   highest setup cost.

## Sources

- ebpfkit-monitor — <https://github.com/Gui774ume/ebpfkit-monitor>
- Datadog, "Detection primitives for eBPF rootkits" — <https://securitylabs.datadoghq.com/articles/detection-primitives-for-ebpf-rootkits/>
- Zaidenberg et al., ICISSP 2024, "Detecting eBPF Rootkits Using Virtualization and Memory Forensics" — <https://scitepress.org/PublishedPapers/2024/124708> (PDF: <https://www.scitepress.org/Papers/2024/124708/124708.pdf>)
- KrakenGuard (load-time eBPF security manager), USENIX NSDI '26 — <https://www.usenix.org/system/files/nsdi26-patel.pdf>
- ControlPlane / Linux Foundation, "eBPF Security Threat Model" (authoritative flagged-helper list) — <https://www.linuxfoundation.org/hubfs/eBPF/ControlPlane%20%E2%80%94%20eBPF%20Security%20Threat%20Model.pdf>
- DEF CON 29, PatH, "Warping Reality — … Linux rootkits using eBPF" (file-based detection as a technique) — <https://media.defcon.org/DEF%20CON%2029/DEF%20CON%2029%20presentations/PatH%20-%20Warping%20Reality%20-%20creating%20and%20countering%20the%20next%20generation%20of%20Linux%20rootkits%20using%20eBPF.pdf>
- A. Fortuna, "eBPF rootkits and the Volatility blind spot" — <https://andreafortuna.org/2026/05/27/ebpf-rootkits/>
- BlackBerry IDA eBPF processor module — <https://blogs.blackberry.com/en/2021/12/reverse-engineering-ebpfkit-rootkit-with-blackberrys-free-ida-processor-tool>
- Red Canary, eBPF malware (runtime) — <https://redcanary.com/blog/threat-detection/ebpf-malware/>
