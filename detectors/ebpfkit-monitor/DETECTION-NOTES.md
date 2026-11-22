# ebpfkit-monitor — detection method & "flagged" helpers

Analysis of <https://github.com/Gui774ume/ebpfkit-monitor> as cloned into this directory.
Author: Guillaume Fournier (Datadog, but not an official Datadog product). License:
Go code Apache-2.0, eBPF programs GPL-2.0.

## What it is

> "`ebpfkit-monitor` is an utility that you can use to statically analyse eBPF bytecode
> or monitor suspicious eBPF activity at runtime. It was specifically designed to detect
> `ebpfkit`." — README

Two independent modes:

| Mode | Subcommands | Needs kernel/root? | What it does |
|------|-------------|--------------------|--------------|
| **Static analysis** | `prog`, `map`, `report`, `graph` | No — just parses an ELF `.o` | Disassembles each program and reports which **helpers** and **maps** each one uses |
| **Runtime monitor** | `start` | Yes — loads its own eBPF, needs root | Hooks the `bpf()` syscall and enforces a **process allowlist** (`--allowed-processes`) |

For our project the **static-analysis mode is the helper-based detector** — it is what
inspects "which helpers a program calls." The runtime mode is *process*-based (who may
call `bpf()`), not *helper*-based, so it is out of scope for helper-evasion.

## How the static detection actually works

The key is `processAssets()` in `pkg/monitor/monitor.go` (lines ~300–347). For every
instruction of every program it keeps the ones that are helper calls:

```go
for _, ins := range p.Instructions {
    if ins.OpCode.Class() == asm.JumpClass &&
       ins.OpCode.JumpOp() == asm.Call &&
       ins.Src != asm.PseudoCall {
        helper := asm.BuiltinFunc(ins.Constant)      // <-- helper ID = call immediate
        m.helpers[helper][p.SectionName] += 1
        m.programHelpers[p.SectionName][helper] += 1
    }
    // ... also records map references
}
```

**In plain terms:** it walks the BPF bytecode, finds every `call` instruction that is a
*helper* call (not a `PseudoCall` to another BPF function), and reads the helper number
from the call instruction's immediate constant. It then builds two indexes:

- `programHelpers[section][helper]` — helpers used by each program.
- `helpers[helper][section]` — programs that use each helper.

`prog --helper BpfProbeWriteUser` just filters programs through that second index
(`ShowProgram`, monitor.go ~162). `report` dumps both indexes.

### There is NO hardcoded "malicious helper" blocklist

`pkg/model/const.go` enumerates **all ~210 helpers** (`HelperFunc`), but that is just a
numeric-ID ↔ name translation table mirroring the kernel's `bpf_func_id`. It is **not** a
list of banned helpers. The analyst chooses which helper to hunt for via `--helper`.

So "flagged helper" here = *whatever helper an analyst decides to query.* The tool's
design and docs treat these as the suspicious ones to look for:

| Helper (kernel name) | `HelperFunc` constant / CLI name | Why it's the one to watch |
|----------------------|----------------------------------|---------------------------|
| `bpf_probe_write_user` | `BpfProbeWriteUser` | Writes into **userspace** memory — the README's headline example (`--helper BpfProbeWriteUser`). Primitive for falsifying syscall results / data read by other processes. |
| `bpf_override_return` | `BpfOverrideReturn` | Overrides a kprobed function's return value — redirect/block syscalls. The tool's *own* access control uses it; future-work note says to replace it with LSM. |

Other helpers a helper-based detector of this kind would reasonably query (present in
`const.go`, relevant to rootkit behaviors in our baselines):

- `bpf_probe_read_user` / `bpf_probe_read_user_str` (`BpfProbeReadUser`, `BpfProbeReadUserStr`) — read another process's memory.
- `bpf_send_signal` / `bpf_send_signal_thread` (`BpfSendSignal`, `BpfSendSignalThread`) — kill/signal processes (e.g. disable security tools).
- `bpf_get_current_pid_tgid` / `bpf_get_current_comm` (`BpfGetCurrentPidTgid`, `BpfGetCurrentComm`) — target selection for hiding.

## Why this matters for our evasion work

The detector recognizes a helper **by the numeric constant embedded in a `call`
instruction**. It performs no data-flow or semantic analysis. That tells us exactly what
an evasion variant must avoid:

- **Do not emit a `call` instruction whose immediate is the flagged helper ID.** If the
  same kernel-level effect can be reached through a *different* helper (different ID), or
  through map operations / tail calls that the analyst isn't querying, the program's
  `programHelpers` set will not contain the flagged helper and `prog --helper <flagged>`
  will not list it.
- Because there is no blocklist, evasion success is **relative to the query**: a variant
  "evades" when the helper the analyst would have queried for the original behavior no
  longer appears. Our results table should therefore pin down, per behavior, *which
  helper the detector queries* and show that the variant's helper set omits it while the
  effect is preserved.

## Commands we will use (static analysis)

```sh
# Full helper+map inventory of an ELF object (our primary detector run):
ebpfkit-monitor report   --asset <rootkit_or_variant>.o

# Does any program use a specific flagged helper? (caught / missed signal):
ebpfkit-monitor prog     --asset <file>.o --helper BpfProbeWriteUser
ebpfkit-monitor prog     --asset <file>.o --helper BpfOverrideReturn

# Per-program detail, optionally dumping bytecode:
ebpfkit-monitor prog     --asset <file>.o --section <sec> --dump

# Maps and a graphviz call graph:
ebpfkit-monitor map      --asset <file>.o
ebpfkit-monitor graph    --asset <file>.o      # writes an SVG
```

`report` is the cleanest baseline/variant detector run: it prints
"eBPF helpers report ... - <Helper>: * <program>: <count>", which is exactly the
caught/missed evidence for our evaluation table.

## Build / environment note

The static-analysis subcommands only call `ebpf.LoadCollectionSpecFromReader` on the ELF
— **no kernel, no root, no BTF** required. The committed `pkg/assets/probe.go` (go-bindata
of the runtime probe) lets `go build ./cmd/ebpfkit-monitor` succeed **without** clang or
kernel headers; those are only needed to rebuild the runtime probe for `start`. See
`../ENVIRONMENT.md` for the Docker setup.
