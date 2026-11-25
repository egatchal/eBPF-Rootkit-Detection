# Design: Live, isolated detection of a genuine eBPF rootkit

**Date:** 2026-11-24
**Status:** Draft for approval
**Author:** brainstormed with Einar Gatchalian (`egatchal`)

## Intent and why

The project's thesis is about **static, helper-based** eBPF rootkit detection and whether
it can be evaded. To judge detectors fairly we run three of them, but they are not the same
class:

- `ebpfkit-monitor` static mode — parses the ELF `.o` **on disk**, no kernel, no load.
- `bpftool prog dump xlated` — can only inspect a program **after it loads** into a kernel.
- Tracee — **behavioral**, watches a program as it runs.

Two of those three (bpftool, Tracee) have so far only been pointed at **benign cases** or at
a **reference reimplementation** we own (`variants/falsify-file-read/harness/falsify.bpf.c`),
**never at the genuine ebpfkit rootkit**. The reason is a deliberate safety rule recorded in
`rootkits/README.md`: rootkits are only ever statically analyzed, never loaded into a kernel.
That rule is correct for the environment we had, because **Docker on WSL2 shares one host
kernel** and cannot contain an *attached* eBPF rootkit — a `--privileged` container is not an
isolation boundary for eBPF, and neither is a second WSL2 distro (all WSL2 distros share the
single kernel).

This work adds a **real isolation boundary** — a disposable guest kernel booted in QEMU,
inside Docker, with no network — so the genuine ebpfkit can be **built, run live via its own
manager, and attached** to a kernel we are about to throw away. That lets the load-based and
behavioral detectors produce **caught/missed verdicts against the real, running rootkit**,
closing the methodological gap that (a) the detectors were never tested against genuine
malware and (b) the load-first detector could not legitimately be pointed at it before.

## Goals

1. A **one-command, Docker-only, shell-agnostic** harness (runs from Git-Bash, WSL, or Linux;
   nothing installed on the Windows host) that boots a **disposable guest kernel** in QEMU
   inside a container, with **no route out of the guest** — the rootkit talks only over an
   isolated, guest-internal interface and its C2 can reach nothing beyond the disposable guest.
2. The guest kernel has `CONFIG_BPF_KPROBE_OVERRIDE` (and the eBPF/BTF configs Tracee and
   CO-RE need) enabled, so programs that cannot load on WSL2 today (e.g. `bpf_override_return`
   cases) load and run here.
3. **Genuine ebpfkit runs live inside the guest**: its Go **manager** is built and executed,
   its eBPF programs load and **attach** to the guest kernel, and at least one rootkit
   behavior is **triggered locally** (via `ebpfkit-client`, no network) so behavioral
   detection has real activity to judge.
4. The **load-based and behavioral detectors run against that live rootkit** and each records
   a **caught/missed** verdict: `bpftool` (dump the live-loaded programs) and Tracee
   (observe load/attach/action).
5. Results feed a new column/section in `results/` stating, per detector, the outcome against
   **genuine running ebpfkit** (distinct from the existing on-disk and reimplementation runs).
6. The harness is **disposable** (guest state discarded each run; host and WSL2 kernel never
   touched) and **reusable** so an evasion variant can be dropped in later the same way the
   reference harness accepts one.

## Non-goals

- Not replacing or changing `ebpfkit-monitor`'s on-disk static analysis — it stays **outside**
  the VM, unchanged, as the pure-static data point.
- Not giving the rootkit any network access or C2 reachability.
- Not persisting the rootkit or ever running it on the host or the shared WSL2 kernel.
- Not running TripleCross in this effort — ebpfkit first; the harness should not preclude it.
- Not building the evasion variants here — only the harness that can **host** them later.

## Anti-goals (would make this a failure even if it "works")

- The rootkit's C2, network discovery, or any payload reaches a real network.
- Any ebpfkit hook attaches to the **real WSL2/host kernel** instead of the guest kernel.
- "Isolation" that is secretly just a privileged container sharing the host kernel — the exact
  mistake this design exists to prevent.
- A harness that only runs from one shell, or that requires a native host install — it must
  honor the project's Docker-only, shell-agnostic rule.

## Constraints

- **Docker-only, no native host installs; scripts shell-agnostic.** (Standing project/user
  rule; see user memory "one Docker environment" and existing `demo.sh`/`run.sh` style.)
- Host: Windows 11 + Docker Desktop + WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`.
- **Nested virtualization may or may not be available.** The harness must use **KVM
  acceleration when present** and fall back to **software emulation (TCG)** when not, so it
  still runs (slower) on a machine without nested virt.
- **ebpfkit is 2021-era Go + eBPF.** It may need patches to build and to load/verify on a 6.x
  guest kernel. This is the largest schedule risk (see Risks).
- The rootkit source is **untrusted** and is built and run **only inside the disposable
  environment**, never in the project workspace or on the host.

## Decisions already made (as decided, do not re-litigate)

- **Isolation = a disposable guest kernel in QEMU, inside a Docker container.** Not a
  privileged container as the boundary, not a second WSL distro.
- **The rootkit runs live and in full:** its Go manager is built and executed in the guest;
  its eBPF programs load and **attach** to the guest kernel. ("Programs-only, no manager" was
  explicitly rejected as not faithful enough.)
- **Guest has no route to the outside.** It gets an isolated, guest-internal-only interface
  (loopback or a NIC with no host forwarding and no external route) so `ebpfkit-client` can
  command the manager, but nothing the rootkit does can leave the disposable guest. *(Resolves
  a builder-check conflict: a literal `-net none` would kill ebpfkit's client↔manager control
  channel and make triggering a behavior impossible; the real intent was containment — no
  route out — not zero NICs.)*
- **Guest kernel config enables `CONFIG_BPF_KPROBE_OVERRIDE`** plus the eBPF/BTF options needed
  for CO-RE and Tracee.
- **Detectors judged against the live rootkit: `bpftool` (load-dump) and Tracee
  (behavioral).** `ebpfkit-monitor` on-disk scan is unchanged and stays outside the VM.
- **The bpftool verdict is recorded along two axes, not collapsed to one:** (a) whether
  ebpfkit is **discoverable** via `bpftool prog show` enumeration at all — its documented
  self-hiding blind spot — and (b) whether, once the program id is obtained from **load-time
  instrumentation** (not from enumeration, which the rootkit may evade), the flagged helper is
  visible in `bpftool prog dump xlated id N`. "Helper visible but program unenumerable" is
  itself a reportable finding.
- **Each live detector gets its own fresh guest boot.** Tracee must be armed *before* ebpfkit
  loads, and Tracee attaches dozens of its own eBPF programs that would pollute bpftool's
  enumeration; a separate boot per detector keeps each detector's view clean.
- **At least one rootkit behavior is triggered locally** (via `ebpfkit-client`) so behavioral
  detection sees activity.
- **Disposable per run; reusable for variants.**

## Open items left to the builder (with my default calls)

These are mine to settle unless the reviewer flags one as changing what gets built; each is my
default, to be confirmed or cheaply adjusted during implementation.

1. **VM tooling — `virtme-ng` vs plain QEMU + a cloud image.** *Default:* choose whichever
   boots cleanest with a full Go + `bpftool` + Tracee userspace **and** the required kernel
   config. Lean toward `virtme-ng` (purpose-built for booting a kernel for eBPF/kernel testing,
   shares a rootfs via virtfs, disposable by nature) **if** a kernel with
   `CONFIG_BPF_KPROBE_OVERRIDE` is readily available or buildable; otherwise a distro cloud
   image whose stock kernel already enables the needed configs. A spike would settle this in
   an hour; absent one, the builder picks on first contact.
2. **Guest kernel source — build a kernel vs reuse a distro kernel that already has the
   configs.** *Default:* reuse a distro kernel if it already enables
   `CONFIG_BPF_KPROBE_OVERRIDE` / `CONFIG_FUNCTION_ERROR_INJECTION` and ships BTF
   (`CONFIG_DEBUG_INFO_BTF`); build a kernel only if no convenient one qualifies.
3. **BTF / CO-RE in the guest.** Tracee and ebpfkit (CO-RE) need `vmlinux` BTF. *Default:*
   ensure the guest kernel exposes `/sys/kernel/btf/vmlinux` (built with
   `CONFIG_DEBUG_INFO_BTF`); fall back to a BTFHUB blob only if not.
4. **Where the detectors run relative to the guest.** *Default:* run them **inside the guest**
   (everything co-located, simplest, and it is what a real target host looks like).
5. **Which ebpfkit behavior(s) to trigger.** *Default:* the behaviors already central to the
   matrix — **hide a directory entry / file** and **falsify a file read** — driven by
   `ebpfkit-client` locally.
6. **Fresh boot vs snapshot per run.** **Decided:** **fresh ephemeral boot** each run, and a
   **separate boot per live detector** (see Decisions) so each detector sees a clean guest.
   Revisit snapshotting only if boot time hurts the workflow.
7. **Patches to build ebpfkit on 6.x.** Unknown until the build is attempted; the builder
   resolves minimally (build/verifier fixes only, no behavior changes) and records them so the
   run is reproducible.

## Success criteria

- `./<harness>/demo.sh` (name TBD by builder) boots the disposable guest with no route out
  (isolated internal interface only), from any of Git-Bash/WSL/Linux, using KVM if available
  and TCG otherwise.
- Inside the guest: ebpfkit's manager builds, runs, and its programs attach; `ebpfkit-client`
  triggers a hiding/falsify action and the effect is observed.
- `bpftool` records both axes: whether ebpfkit is **enumerable** via `prog show`, and whether
  the flagged helpers (`bpf_probe_write_user`, `bpf_override_return`) are visible in
  `prog dump xlated id N` once the id is obtained from load-time instrumentation →
  **caught/missed** on each axis.
- Tracee observes the load/attach/action and the run records **caught/missed** (signature trips
  or does not), consistent with how the existing Tracee stub reports.
- A results doc states, per detector, the verdict **against genuine running ebpfkit**, separate
  from the on-disk and reimplementation runs.
- Tearing the harness down leaves the host and WSL2 kernel untouched (verified: no ebpfkit
  programs/maps present outside the guest).

## Risks

1. **ebpfkit won't build or verify on a 6.x guest kernel** (2021-era code). *Highest schedule
   risk.* Mitigation: attempt the build early (a spike would do this in isolation); keep
   patches minimal and recorded; if the manager is unsalvageable, fall back is a documented
   decision, not a silent scope cut.
2. **No nested virt on the host → TCG emulation only.** Mitigation: support the TCG fallback
   from the start; accept slower boots; document expected timing.
3. **Guest lacks BTF → CO-RE/Tracee fail.** Mitigation: default kernel choice requires BTF;
   BTFHUB fallback documented.
4. **Accidental containment failure** (a route to the outside, or attach to the wrong kernel).
   Mitigation: the guest interface is asserted to be isolated with **no host forwarding and no
   external route** (not merely firewalled); a teardown check confirms no ebpfkit artifacts
   exist on the WSL2 kernel after a run; these checks are part of success criteria.

## Impact on existing repo material

- `rootkits/README.md` safety policy is **updated** to document the new, bounded exception:
  the genuine rootkit may be run **only** inside the disposable guest kernel, no network,
  discarded after use — and never on the host/WSL2 kernel. The "only ever statically analyzed"
  statement becomes "statically analyzed in the workspace; run live only inside the isolated
  disposable VM."
- `results/` gains a record of detector verdicts against the live rootkit.
- `detectors/README.md` / `evasion-matrix.md` note that bpftool and Tracee now have a
  genuine-rootkit data point, not only benign/reimplementation ones.

## Ethics & scope

Authorized academic security research. The genuine rootkit runs only in a disposable,
network-isolated guest kernel that is destroyed after use; the host and the shared WSL2 kernel
are never exposed to it. All samples are already public. This strengthens the defensive aim:
it lets the detectors be judged against the real threat instead of a stand-in.
