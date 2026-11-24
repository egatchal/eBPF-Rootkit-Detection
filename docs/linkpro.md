# LinkPro — the real-world anchor for this project

Working note tying the **LinkPro** eBPF rootkit to our detector, our watched-helper set,
and our baseline behaviors. LinkPro is the "this is not hypothetical" case the README
cites: a real rootkit found in production, not a research sample like `ebpfkit`.

**Source:** T. Letailleur (Synacktiv CSIRT), "LinkPro: eBPF rootkit analysis," 2025-10-14,
<https://www.synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis> (reference [5]).
Facts below are from that write-up; where it is silent we say so — those gaps are research
hooks, not settled facts. We have **not** obtained or analyzed the sample ourselves.

## What it is

- Found during IR on compromised **AWS** infrastructure. Initial access via an
  internet-exposed **Jenkins** (CVE-2024-23897), pivoting into the CI/CD pipeline of
  several **Amazon EKS** clusters; a malicious image (`kvlnt/vv`) was deployed to them.
- LinkPro itself is a **Go** backdoor (built with `cilium/ebpf` / `ebpf-go`) that ships
  **two BPF objects**: a **Hide** module (self-concealment) and a **Knock** module (remote
  "magic packet" activation). It also carries a **userland `libld.so`** fallback used when
  eBPF is unavailable or disabled (`-ebpf 0`).

## The two eBPF modules, their attach points and helpers

| Module | Programs / attach points | Helpers named by the write-up | Purpose |
|--------|--------------------------|-------------------------------|---------|
| **Hide** | tracepoints `sys_enter/exit_getdents[64]`, `sys_enter_bpf`; **kretprobe `sys_bpf`** | `bpf_probe_read_user`, `bpf_map_update_elem`, **`bpf_override_return`**, `bpf_printk` | Hide its files/PIDs from `getdents`; hide its own BPF program IDs from `bpftool` |
| **Knock** | **XDP** `xdp_ingress`, **TC** `tc_egress` (clsact, direct-action) | (summary-only) `bpf_csum_diff`, `bpf_htons/ntohs/ntohl`, `bpf_ktime_get_ns`, `bpf_map_lookup_elem` | Port-knock C2 gate: a SYN with TCP window `54321` opens a 1-hour window per source IP; rewrites dest/source port 2233 ↔ real port |

> Helper names in **bold/plain** are verbatim from the page; the Knock row's helpers came
> from the report's summarized (non-verbatim) section — treat as likely, not certain.

## How it maps onto our framework

LinkPro splits exactly along the line our project draws — some behaviors route through the
**watched** helpers, one routes through an entirely different set.

| LinkPro behavior | Our baseline (see `../rootkits/README.md`) | Watched helper involved | Caught by a helper-based detector? |
|------------------|--------------------------------------------|-------------------------|-----------------------------------|
| Hide files / PIDs from `getdents` | **Hide a directory entry** | user-buffer write (see open question below) | **If** it uses `bpf_probe_write_user` → yes |
| Hide own BPF prog IDs from `bpftool` | ebpfkit **self-defense** (`kretprobe/sys_bpf`) | **`bpf_override_return`** | **Yes** — `prog --helper BpfOverrideReturn` would list it |
| Magic-packet C2 gate (XDP/TC) | *(no baseline — network layer)* | none of our watched set | **No** — invisible to a `BpfProbeWriteUser`/`BpfOverrideReturn` query |

So `ebpfkit-monitor` (static mode) would **catch LinkPro's self-hiding** via
`BpfOverrideReturn`, exactly as it catches ebpfkit — but a query for the two canonical
helpers would **completely miss the Knock module**, because packet manipulation lives in a
different helper family. That is our "one query never covers a multi-behavior rootkit" point,
observed in the wild.

## The directory-hiding technique — and the open question that matters most to us

ebpfkit hides an entry by **overwriting buffer bytes** with `bpf_probe_write_user`
(`fs_action_user.h`, `fa_override_getdents_user`). LinkPro uses a **different technique for
the same effect**: on `sys_exit_getdents[64]` it does **not** overwrite the entry — it adds
the hidden entry's `d_reclen` to the **preceding** record's `d_reclen`, so the kernel's
dirent walker **skips over** the hidden entry. (Entries matching `.tmp~data` / `.system`, or
`/proc/<pid>` for PIDs in `pids_to_hide_map`.)

**The write-up never names the helper that writes the modified `d_reclen` back into the user
buffer.** This is the single most important gap for us:

- Writing even one field back into the caller's dirent buffer is a **userspace memory write**,
  which in classic eBPF has only one primitive — `bpf_probe_write_user` — the flagged helper.
  If LinkPro uses it, the Hide module is caught on that helper too, and the `d_reclen` trick is
  only a *smaller* write, not an *evasion*.
- This is consistent with our **Strategy 1 wall finding** (`../variants/falsify-file-read/`):
  there is no second user-memory-write helper and no kernel-write helper at all, so any
  user-buffer tampering is forced back onto `bpf_probe_write_user`. LinkPro bumping a length
  field instead of rewriting content does not escape that — it still writes user memory.
- **Open item:** confirm the actual helper by analyzing the Hide BPF object
  (b8c8f988…). If it somehow avoids `bpf_probe_write_user`, that would be a real-world
  counterexample to our wall and worth chasing hard. Our current evidence says it cannot.

LinkPro's own self-hiding was also **incomplete**: it added only program FDs (not map/link
FDs) to `main_ebpf_progs`, so its maps, links, and PID stayed visible — a reminder that even a
production rootkit's evasion had holes.

## Caveat to carry into the report

LinkPro's **`libld.so` fallback** reproduces the *same* hiding (hooks `fopen`/`getdents`/
`kill`/`open`/`readdir`, strips port-2233 lines from `/proc/net/*`, hides `ld.so.preload`)
entirely in **userland** when eBPF is off. Defeating or detecting the eBPF path does not
defeat the attacker — it removes one of their tools. Helper-based eBPF detection is one lens,
not a complete defense.

## Obtaining the Hide object (for a real-sample detector run)

To answer the open question above with evidence, we would run
`ebpfkit-monitor report` on LinkPro's actual Hide BPF object — the same static-only
method we use for `ebpfkit`. Availability, checked 2026-11-24:

**The embedded objects are not independently distributed.** The Hide/Knock objects live
*inside* the LinkPro Go executable ("parent binary") as embedded resources, exactly like
`ebpfkit` embeds its objects. Malware repositories catalog the parent binary, not the
embedded `.o`. So the path is: obtain a parent binary → carve the Hide object out of it →
analyze the object. The parent is a live backdoor; it is **never run**, only opened to lift
out the (static-only) `.o`.

**Known hashes (SHA-256), from the Synacktiv YARA rules** (`synacktiv/synacktiv-rules`,
`2025/linkpro/mal_linkpro_elf.yar`, rules dated 2025-10-13):

| Artifact | SHA-256 | Note |
|----------|---------|------|
| Parent binary (passive sample) | `d5b2202b7308b25bda8e106552dafb8b6e739ca62287ee33ec77abe4016e698b` | acquisition target |
| Parent binary (active sample) | `1368f3a8a8254feea14af7dc928af6847cab8fcceec4f21e0166843a75e81964` | acquisition target |
| **Hide** BPF object | `b8c8f9888a8764df73442ea78393fe12464e160d840c0e7e573f5d9ea226e164` | what we want to scan; embedded |
| Knock BPF object | `364c680f0cab651bb119aa1cd82fefda9384853b1e8f467bcad91c9bdef097d3` | embedded |
| `libld.so` fallback | `b11a1aa2809708101b0e2067bd40549fac4880522f7086eb15b71bfb322ff5e7` | embedded, userland |
| `arp_diag.ko` module | `9fc55dd37ec38990bb27ea2bc18dff0bb2d16ad7aa562ab35a6b63453c397075` | embedded, never loaded |

**Where to get a parent binary (both need access we do not currently have):**

- **VirusTotal** — almost certainly lists both parent hashes; *downloading* needs VT
  Enterprise / academic access. A **uci.edu** affiliation is the most promising lever
  (check with UCI IT/security or an advisor for VT academic access).
- **MalwareBazaar** (abuse.ch) — may host the parents (free account; samples arrive zipped
  with password `infected`). Presence was **not confirmed**: automated fetch hit an
  anti-bot interstitial, so it must be checked from a real browser.

**Carving the Hide object once a parent is in hand:** the embedded BPF modules are
`ET_REL` ELF objects with `e_machine == 0xf7` (BPF). Scan the parent for ELF magic
(`\x7fELF`) with that machine type and extract each region — no execution. Our
`../tools/extract-assets/` already carves `ebpfkit`'s embedded objects and is the natural
place to add a generic "carve BPF `.o` from any binary" mode.

**Verifying a carved object is the right one:** confirm its SHA-256 is `b8c8f988…` and that
it contains the Hide marker strings from the Synacktiv rule `MAL_LinkPro_Hide_ELF_BPF_Oct25`
— `"BPF cmd: %d, start_id: %u"` and `"HIDING NEXT_ID: %u"`.

> Expected payoff is bounded: our Strategy 1 wall predicts the Hide object will show
> `bpf_probe_write_user` for the `d_reclen` write (plus `bpf_override_return`). A real-sample
> run corroborates that; the only high-value surprise would be its **absence**, which would
> be a counterexample to the wall. Source rules/hashes:
> <https://github.com/synacktiv/synacktiv-rules/tree/main/2025/linkpro>.

## Confidence and gaps

- **Verbatim-sourced:** the two modules, their attach points, `bpf_override_return` use for
  `sys_bpf`→`-ENOENT`, the `d_reclen` getdents technique, the `libld.so` fallback, the port
  2233 / window 54321 constants, EKS/Jenkins initial access.
- **Summary-sourced (verify before citing):** the Knock module's exact helper list and the
  precise checksum/port-rewrite flow.
- **Not stated by the page:** whether `bpf_probe_write_user` is used anywhere; the helper that
  writes `d_reclen`; the exact Hide-module program count; any LSM hook.
