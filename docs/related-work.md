# Related work

Grouped by what each body of work contributes to this project: the threat we model (eBPF
rootkits), the detection method we measure against (static helper-ID scanning), the defenses we
point toward (behavioral/runtime), the static analysis that checks safety but not intent, and the
evasion theory our taxonomy descends from. Cross-ref `detectors/LANDSCAPE.md` for how each detector
is used as an instrument, and `results/cross-detector.md` for the measurements.

## eBPF rootkits (the threat modeled)

- **ebpfkit** (G. Fournier, 2021) — canonical eBPF rootkit; the baseline and the detector tool's
  namesake. <https://github.com/Gui774ume/ebpfkit>
- **TripleCross** (h3xduck, 2022) — full eBPF rootkit: syscall hooks + XDP C2 + injection. A
  measured baseline (`results/baseline-rootkits.md`). <https://github.com/h3xduck/TripleCross>
- **bad-bpf** (pathtofile) — small offensive CO-RE programs (bpfdos, writeblocker, exechijack,
  pidhide, sudoadd, textreplace); measured loadable baselines. <https://github.com/pathtofile/bad-bpf>
- **LinkPro** (Synacktiv, 2025) — in-the-wild eBPF rootkit found on AWS infrastructure; motivation,
  plus published YARA rules. <https://www.synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis>

## Helper / signature-based detection (what we measure against)

- **ebpfkit-monitor** (G. Fournier) — static ELF helper-ID scan; our D0 baseline (watches
  `#36`/`#58`). <https://github.com/Gui774ume/ebpfkit-monitor>
- **ControlPlane / Linux Foundation, eBPF Security Threat Model** — the dangerous-helper list our
  watchlist is drawn from (`bpf_probe_write_user`, `bpf_probe_read_user`, `bpf_override_return`,
  `bpf_send_signal`).
- **Datadog, "Detection primitives for eBPF rootkits"** — load-time helper detection in practice;
  maps helpers to behaviors. <https://securitylabs.datadoghq.com/articles/detection-primitives-for-ebpf-rootkits/>
- **Elastic, "Suspicious Usage of bpf_probe_write_user"** — a shipped detection rule keyed on a
  dangerous helper (fires at runtime, not on a static object).

## Behavioral / runtime detection (the defense we point toward)

- **Falco**, **Cilium Tetragon**, **Aqua Tracee** — the eBPF security monitors actually deployed in
  practice; they watch syscall/LSM *events* (behavior), not a static helper list. These, not a
  static scanner, are what ships; our measured target is the static/load-time helper-ID axis.

## Static analysis of eBPF (safety, not malice)

- **Gershuni et al., "Simple and Precise Static Analysis of Untrusted Linux Kernel Extensions"**
  (PLDI 2019) — the PREVAIL analyzer; abstract interpretation proving memory safety. Establishes
  that eBPF static analysis targets *safety*, not intent. <https://seahorn.github.io/papers/ebpf-pldi19.pdf>
- **Huang et al., "SoK: Memory Safety for eBPF"** (IEEE S&P 2025) — surveys static analysis over
  malicious eBPF, but to *count* unsafe operations, not to classify a file as malicious.

## Evasion theory (why substitution works)

- **Wagner & Soto, "Mimicry attacks on host-based intrusion detection systems"** (ACM CCS 2002) —
  the foundational result that signature/behavioral detectors are evadable by semantically
  equivalent substitution. The R1 (substitution) root of our taxonomy is a measured instance of
  this; lead the related-work section here.
- **Nadim et al.** (2023) — rootkit-detection taxonomy (signature-based vs cross-view) that
  `results/.../context` and the evasion taxonomy build on.

## Adjacent detection

- **Memory-forensics detection of eBPF rootkits** (SCITEPRESS 2024) — the same helper-scan logic
  applied to a kernel memory image rather than an on-disk object. <https://www.scitepress.org/Papers/2024/124708/124708.pdf>

## Threat framing

- **Mansouri, "Analyzing eBPF Rootkits through the MITRE ATT&CK Framework"** (Université Libre de
  Bruxelles, 2026) — MITRE ATT&CK mapping of eBPF rootkits. **Master's thesis, not peer-reviewed;
  cite as such.** <https://cylab.be/publications/90/2026-analyzing-ebpf-rootkits-through-the-mitre-attck-framework>

---

### Positioning (for the writeup)

1. Lead with **Wagner & Soto**: our contribution frames as a *measured* instance of a known attack
   class (mimicry/substitution), specialized to eBPF helper-ID detection and quantified.
2. Be explicit about scope: the detectors that ship are mostly **behavioral/runtime** (Falco,
   Tetragon, Tracee, Datadog); our measured target is **static/load-time helper-ID scanning**
   (ebpfkit-monitor and our re-implementation). We evade that axis; we do not claim to evade
   behavioral detection — it is the open defense we point toward.
3. The verifier / PREVAIL line establishes that eBPF static analysis checks **safety, not intent**,
   which is why a verifier-compliant program is the right scope and why passing it is a premise,
   not an evasion result.
