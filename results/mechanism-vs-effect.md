# Mechanism vs. effect — what the corpus measures against two kinds of detector

This note organizes the measured results using a long-standing distinction from rootkit detection:
a detector can watch a program's **mechanism** (which functions/helpers/attach points it uses) or its
**effect** (what changes in system state). Watching effect by enumerating state two independent ways
and diffing them is **cross-view detection** (Wang et al., 2005). We do not claim this distinction —
it predates eBPF by two decades — but our corpus lets us see where each kind of detector lands on
the same 82 techniques, which is the point of the measurement.

## Mechanism detectors miss what is built around their list — and moving the check later does not help

Most deployed eBPF detection is mechanism-based: it flags programs that use specific watched helpers.
This is the method in the published literature (Zaidenberg et al., 2024, a five-helper watchlist over
memory-acquired programs) and in current practice (Datadog, 2026, the same helper set read at
`BPF_PROG_LOAD`). Our static scanner is an in-repo re-implementation of that approach; `bpftool` and
`loadtime` are the runtime/load-time members of the same family.

Measured over the corpus, the family's weakness is uniform. The hardened static scan catches 50 of 82
and **32 survive** — every survivor reaches its goal through an unwatched primitive (a sibling read
helper, a kfunc, a plain typed load, an off-axis channel). The dynamic members **inherit the same
blind spots**: `bpftool` (8 caught) and `loadtime` (9 caught) each flag a subset of what the static
scan already flagged — relocating the checkpoint from the ELF file to the load syscall changes *when*
you look, not *what for*. `loadtime` is additionally blind to an entire class by construction: it
watches `check_helper_call`, so it never sees kfuncs. This is consistent with the known weakness of
signature/watchlist detection — it is evadable by substitution (Nadim et al., 2023) — observed here
across the static *and* dynamic members of the family at once.

## The one effect-based detector misses most of the corpus — for a different reason

`tracee` is the exception in our set: its core rootkit detectors are genuinely effect/cross-view, not
mechanism. `hidden_kernel_module` reconciles the kernel's module list against the kset and latch-tree
views and flags the delta; `hooked_syscall`/`hooked_seq_ops`/`hooked_proc_fops` flag function-table
pointers that resolve outside kernel text. Such checks are not defeated by helper substitution.

Yet `tracee` catches only 2 (61 missed; the remaining rows are recorded load walls) — and **not**
because it is secretly mechanism-based. It is because our techniques produce **little or no state
change in the surface it enumerates**: we read, exfiltrate, and tamper with syscall results; we do not
hide modules or overwrite the syscall table, so a detector enumerating those tables finds nothing
wrong. The two catches confirm the boundary rather than contradict it — one fixture was visible to
`tracee`'s `ftrace_hook` enumeration (its `kretprobe` sibling, on the same symbol, was not — a
measured effect-*visibility* asymmetry), and the other tripped a module-load rule firing on a
`modprobe` in the deed's *deployment*, not its payload.

## The observation/action boundary, and the honest limit

Putting the two families together, one class of technique sits beneath both: **observation**. A covert
read copies a value out and changes no enumerable state, so it evades mechanism detection (unwatched
read primitives) and state/cross-view detection (nothing to diff). This is a known shape — passive
attacks are harder to detect than active ones precisely because they alter no data (Stallings), and
cross-view detection is understood not to flag a rootkit that does not hide — our contribution is only
to instantiate and measure it for eBPF primitives, where the read goal is the hardest in the corpus.

The limit must be stated carefully: "no enumerable state change" is **not** "undetectable." A
different axis — execution-*timing* anomalies — can perturb on reads (e.g. Trace of the Times, 2025,
catches file-hiding via kernel-function latency), and is outside both families discussed here. Our
claim is scoped to mechanism and state/cross-view detection, not to side-channel approaches.

## What this adds

The measurement does not propose a new detector or a new detection principle. It reports, on one
corpus and across both detector families, *where* the watched-mechanism approach that dominates eBPF
tooling stops seeing — and that the gap persists from static scan through load-time to runtime. That
some eBPF-monitoring limits are inherent rather than addressable is itself a known practitioner
observation (Trail of Bits, 2023); here it is grounded in per-technique measurement.

## References

- Wang, Beck, Vo, Roussev, Verbowski. *Detecting Stealth Software with Strider GhostBuster.* DSN 2005
  (MSR-TR-2005-25). — cross-view detection.
- Zaidenberg, Kiperberg, Menachi, Eitani. *Detecting eBPF Rootkits Using Virtualization and Memory
  Forensics.* ICISSP 2024, pp. 254–261. — the canonical helper-watchlist eBPF detector.
- Datadog Security Labs (Susini, Muir). *Detection Primitives for eBPF Rootkits.* 2026. — load-time
  helper fingerprinting in practice.
- Nadim, Lee, Akopian. *Kernel-level Rootkit Detection, Prevention and Behavior Profiling: A Taxonomy
  and Survey.* arXiv:2304.00473, 2023. — signature detection is evadable by modification.
- Stallings. *Cryptography and Network Security.* — the passive-vs-active detectability distinction.
- Landauer et al. *Trace of the Times: Rootkit Detection through Temporal Anomalies in Kernel
  Activity.* 2025. — timing-anomaly detection (a separate axis).
- Trail of Bits. *Pitfalls of relying on eBPF for security monitoring.* 2023. — some limits are
  inherent to the platform.

Measured data behind this note: `results/full-corpus-scan.md` (static), `results/runtime-corpus.md`
(runtime matrix), `results/cross-detector.md` (reconciliation).
