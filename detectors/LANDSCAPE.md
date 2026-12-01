# eBPF rootkit detector landscape — what we measure, and what's deferred

> **Purpose.** This survey fixes how detectors are used in the measurement study: which
> detector is the *instrument* we measure against now, which others are documented but deferred
> to later stages, and — for each — how it works in one line and why it is or isn't a column in
> the coverage grid. Sources are listed at the end; two are flagged as unverified.

## Framing (the load-bearing distinction)

**The detector is a borrowed instrument, not a contribution.** We measure the coverage of the
*established* static helper-ID detection approach. Neither the approach nor the watchlist is
original to this work:

| Layer | Original here? | Source |
|-------|:--:|--------|
| The **approach** — flag programs that call dangerous helper IDs | No | `ebpfkit-monitor`; predates this project |
| The **watchlist** — *which* helpers are dangerous (`#36 #58 #109 #112 #147` …) | No | ControlPlane / Linux Foundation **eBPF Security Threat Model** |
| The **scanner code** — `static-scan`'s `llvm-objdump`+awk pipeline, self-check | Yes (in-repo) | our implementation |

The contribution of this work is **not** a detector. It is (1) the **coverage measurement** —
what fraction of the malicious-behavior space the established approach misses — and (2) the
**evasion taxonomy** that explains *why* (off-helper-axis effects: kfuncs, program-types,
cross-object/-time dataflow). Using the field's real approach, faithfully and cited, is what
makes the result about the field and not about a strawman we built.

---

## Grounding in prior work — the caught baselines

The malicious behaviors we measure are **not invented**: they are the in-program helper
capabilities of the **ControlPlane / Linux Foundation eBPF Security Threat Model**, which lists
`bpf_probe_write_user`, `bpf_probe_read_user`, `bpf_override_return`, and `bpf_send_signal` with
their effects and privilege requirements. Each watched helper is one **caught baseline** — the
straightforward, detectable version of a behavior — and industry detection guidance maps the same
helpers to the same behaviors (Datadog: `override_return` → hiding files/processes,
`probe_write_user` → tampering `ss`/`netstat`/auth output, `send_signal` → killing EDR/auditd).

| Caught baseline (behavior) | Watched helper | Prior-work anchor |
|----------------------------|----------------|-------------------|
| read another process's memory | `#112` probe_read_user | LF threat model (privilege: CAP_BPF+CAP_PERFMON) |
| tamper user memory (falsify) | `#36` probe_write_user | LF threat model; Datadog; Ben-Gurion helper-set research |
| forge a syscall return (hide / deny) | `#58` override_return | LF threat model; Datadog (hide files/procs) |
| kill / signal a process | `#109` send_signal | LF threat model; Datadog (terminate EDR) |

**Two honest notes on the literature** (searched 2026-11-27):

- **No published paper uses this exact four-way split.** The nearest *formal* framings are MITRE
  ATT&CK mappings of eBPF rootkits (CyLab) and the LF threat model's per-helper listing. Our
  baseline taxonomy is a helper-anchored **synthesis** of those, presented as such.
- **The literature's emphasis is skewed toward write/override/signal** (tamper, hide, kill);
  **read is under-covered** — `bpf_probe_read_user` appears in the threat model mainly as a
  *privilege requirement*, not as a studied capability. This is the opening for the present work:
  our attack-surface analysis shows **read is where detection is weakest** (five data sub-types ×
  many interchangeable helper routes, plus off-axis exits — see `../results/attack-surface.md`), so
  we take the under-studied read side seriously rather than re-measuring the well-covered one.

Sources for this section are in **Sources** below (LF threat model, Datadog, CyLab, Sysdig, CSA).
The CyLab reference was verified (2026-11-30): it is a 2026 Université Libre de Bruxelles **master's
thesis** (Mansouri), not a peer-reviewed paper — cite it as a thesis and do not lean on it for a core claim.

---

## Stage 1 — the current instrument: static helper-ID scanning

Two **faithful implementations of the same approach**, so a miss is confirmed by two tools (one
external) rather than asserted by one:

| Column | What it is | Provenance |
|--------|-----------|-----------|
| `ebpfkit-monitor` | external Go tool; ELF+BTF parse, lists programs calling a given helper | Gui774ume (Datadog researcher) — **external**, cited |
| `static-scan` | in-repo re-implementation; `llvm-objdump`+awk, extensible watchlist, self-check | **ours** — a reference implementation, not a contribution |

**How it works, simply:** read the compiled `.bpf.o`, find every `call` instruction, read the
helper ID from the instruction's immediate, flag the program if any ID is on the watchlist.
Pure pattern matching — no reasoning about what the program *does*. This is the approach the
`variants/` fixtures are built to evade.

> `static-scan` and `ebpfkit-monitor` are the **same detection axis**. "Both miss it" means
> "the helper-ID approach misses it, confirmed by two implementations, one of them ours" — not
> "two independent approaches agree."

---

## The wider landscape (classified)

Every other detector/analyzer we found, grouped by what it actually does. The "Role" column is
the staging decision.

| Class | How it works (one line) | Input | Checks | Static? | Real examples | Role in study |
|-------|-------------------------|-------|--------|:--:|---------------|---------------|
| **Static helper-ID (malice)** | match `call` immediates vs a dangerous-helper watchlist | `.bpf.o` | malice | yes | `ebpfkit-monitor`, `static-scan` | **Stage 1 — current columns** |
| **Static safety analysis** | abstract interpretation: simulate all paths with value *ranges* to prove no unsafe op | bytecode | **safety, not malice** | yes | kernel **verifier**, **PREVAIL**, zone-domain AI, Huang SoK | **Excluded** — wrong goal (see below) |
| **Load-time enumeration** | list loaded progs/maps, compare enumerated set vs direct `prog show id N`, dump `xlated id N` | running kernel | malice | no (needs load) | `bpftool` cross-check (Datadog) | **Stage 2 — later column** (load path) |
| **Runtime behavioral** | attach probes, watch syscall/LSM events against named signatures | live events | malice | no (needs run) | Tracee, Tetragon, Falco, Zygarde, sunlight | **Stage 2 — later column**; Tracee already run on the 5 benign cases |
| **Signature** | match byte/string/size patterns against the compiled object | `.o` bytes | malice (known samples) | yes | **YARA** (Synacktiv LinkPro rules) | **Stage 3 — later column**, different axis |
| **Memory forensics** | same helper-scan logic, run against a kernel memory dump | memory image | malice | yes (no exec) | Volatility-style scan (SCITEPRESS 2024) | **Documented, likely excluded** (needs memory image) |
| **Building blocks** | hash xlated insns / enumerate from memory — plumbing, not a detector | varies | — | — | `bpf-rs`, `memf-linux` | Not a column |

### Why "static safety analysis" is excluded despite being static

The verifier, PREVAIL, and the zone-domain abstract-interpretation work are the *sophisticated*
static tools — but they reason about **memory safety**, not **malice**. They simulate every path
tracking a *range* of possible register values (e.g. `r1 ∈ [0, 4095]`) and prove no out-of-bounds
access, no bad pointer, guaranteed termination. A rootkit that reads another process's
credentials and writes a falsified buffer is perfectly memory-safe — the verifier passes it. So
sophistication does not rescue static detection here: the smart machinery solves a different
problem, and **no one has pointed it at intent.** That gap is where this study sits. (Huang et
al.'s SoK *does* run static analysis over 102 malicious eBPF programs, but only to *count* unsafe
operations as a statistic — not to detect a given file as malicious.)

---

## Staging summary

- **Stage 1 (now):** static helper-ID — three columns, all runnable:
  `ebpfkit-monitor` (external, `{36,58}`), `static-scan` (hardened, D2), and
  **`naive-helper-scan`** (`detectors/naive-helper-scan/` — flat `{36,58,109,112}`, *no* context
  rules), the minimal baseline that shows what `static-scan`'s refinements buy. The benign
  **D3-lever probes** (`benign/D3-PROBES.md`) make the false-positive cost of the Stage-3 rules
  measurable.
- **Stage 2 (later):** load-time (`bpftool` cross-check) and behavioral (Tracee) — measurable
  only on the subset of fixtures that actually **load/run**. The `variants/` fixtures are
  source-only with offsets elided (the one deliberate exception is `read/loader-differential`, the R4 load-time-introduction fixture), so for them these columns are `⊘ cannot-inspect` by
  construction — itself a finding (static-source programs are invisible to load-time/behavioral
  tools). The 5 benign cases *were* loaded+run and already have real data here.
- **Stage 3 (optional):** signature (YARA, with public rules marked as imported) and, if desired,
  a different-axis static source analyzer (Semgrep on the `.bpf.c`). Memory forensics stays
  documented-but-excluded unless a memory-image pipeline is in scope.

The gating constraint throughout: real load-time/behavioral verdicts on the malicious fixtures
need the **gated live-load path** (`isolated-vm/`) and un-elided offsets, which crosses the
project's static/source-only guardrail. So Stage 1 is the in-scope core; later stages are
scoped additions, not prerequisites.

---

## Sources

- ebpfkit-monitor — <https://github.com/Gui774ume/ebpfkit-monitor>
- ControlPlane / LF eBPF Security Threat Model — <https://www.linuxfoundation.org/hubfs/eBPF/ControlPlane%20—%20eBPF%20Security%20Threat%20Model.pdf>
- Datadog, *Detection primitives for eBPF rootkits* — <https://securitylabs.datadoghq.com/articles/detection-primitives-for-ebpf-rootkits/>
- Datadog, *eBPF rootkit installation attack* (helper→behavior detection rule) — <https://docs.datadoghq.com/security/default_rules/def-000-5zt/>
- Mansouri, Z., *Analyzing eBPF Rootkits through the MITRE ATT&CK Framework* — 2026 Université Libre de Bruxelles **master's thesis** (CyLab), verified 2026-11-30 — <https://cylab.be/publications/90/2026-analyzing-ebpf-rootkits-through-the-mitre-attck-framework>
- Sysdig, *eBPF offensive capabilities* — <https://sysdig.com/blog/ebpf-offensive-capabilities/>
- Cloud Security Alliance, *eBPF Offensive Capabilities* — <https://cloudsecurityalliance.org/articles/ebpf-offensive-capabilities-get-ready-for-next-gen-malware>
- Elastic, *Suspicious Usage of bpf_probe_write_user Helper* — <https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/linux/persistence_bpf_probe_write_user>
- Red Canary, *eBPF malware* — <https://redcanary.com/blog/threat-detection/ebpf-malware/>
- Synacktiv, *LinkPro: eBPF rootkit analysis* (YARA rules) — <https://www.synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis>
- Memory-forensics detection of eBPF rootkits (SCITEPRESS 2024) — <https://www.scitepress.org/Papers/2024/124708/124708.pdf>
- Huang et al., *SoK: … Memory Safety for eBPF* (IEEE S&P 2025) — <http://www.nebelwelt.net/files/25Oakland.pdf>
- Zygarde (CO-RE rootkit detector, runtime) — <https://github.com/waldh4ri/zygarde>
- sunlight (host rootkit revealer, runtime) — <https://github.com/tstromberg/sunlight>
- Tetragon — <https://github.com/cilium/tetragon>
- bpf-rs (xlated-insn hashing) — <https://docs.rs/bpf-rs>
- memf-linux (memory enumeration) — <https://docs.rs/memf-linux>

> **Zone-domain source (resolved 2026-11-30):** the primary source for zone-domain abstract
> interpretation of eBPF is **Gershuni et al., *Simple and Precise Static Analysis of Untrusted
> Linux Kernel Extensions*, PLDI 2019** — the **PREVAIL** analyzer (Crab framework). Cite this,
> not the *eBPF-Based Cybersecurity Mechanisms* SLR (arXiv `2608.27511`), which references it
> secondhand. Primary: <https://seahorn.github.io/papers/ebpf-pldi19.pdf> · ACM DOI 10.1145/3314221.3314590
