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

## Confidence and gaps

- **Verbatim-sourced:** the two modules, their attach points, `bpf_override_return` use for
  `sys_bpf`→`-ENOENT`, the `d_reclen` getdents technique, the `libld.so` fallback, the port
  2233 / window 54321 constants, EKS/Jenkins initial access.
- **Summary-sourced (verify before citing):** the Knock module's exact helper list and the
  precise checksum/port-rewrite flow.
- **Not stated by the page:** whether `bpf_probe_write_user` is used anywhere; the helper that
  writes `d_reclen`; the exact Hide-module program count; any LSM hook.
