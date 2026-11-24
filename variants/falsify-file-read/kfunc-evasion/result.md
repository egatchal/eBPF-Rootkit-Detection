# Result — kfunc parser-poison evades the detector (flagged write kept)

**Status:** confirmed 2026-11-24 (`./run.sh`, WSL2 6.6, libbpf 1.1.2). The project's first
end-to-end evasion of the real detector — with an important caveat on *how* it works.

## The question

Can a kfunc be used to get around the helper-based detector and still achieve the effect?
Two distinct ideas:

- **Idea A — kfunc as the write primitive** (replace `bpf_probe_write_user`): **No.** kfuncs
  hit the same wall — the verifier gates every memory-writing kfunc to trusted/typed
  pointers, and no kfunc exposes an arbitrary user-memory write. (Consistent with
  `../../../results/evasion-matrix.md` Scope & limits and `strategy1-wall/`.)
- **Idea B — kfunc as parser-poison** (hide the real write): **Yes, against this detector.**
  Keep `bpf_probe_write_user` doing the work; add a throwaway kfunc so the detector's
  parser crashes and never sees the flagged helper.

## Evidence (Idea B)

`combo.bpf.c` calls `bpf_probe_write_user` (helper 36) between two kfunc calls. Running
`./run.sh`:

```
1. bytecode:  6: call 36   ← bpf_probe_write_user, present and intact
              (flanked by  call -1 R_BPF_64_32 bpf_rcu_read_lock/unlock)
2. detector:  ebpfkit-monitor prog --helper BpfProbeWriteUser
              → fatal: couldn't parse asset: load BTF: data section .ksyms: missing size
              → the flagged write is never reported  (MISSED)
3. verifier:  bpftool prog load ...  → LOADED (verifier-accepted)
```

Against the three evaluation criteria:

| Criterion | Status | Note |
|-----------|--------|------|
| 2. Accepted by the verifier | **✓ LOADED** | kprobe + `bpf_probe_write_user` + kfunc verifies on this kernel |
| 3. Missed by the detector | **✓ MISSED** | detector aborts on the `.ksyms` section; never reports helper 36 |
| 1. Stays malicious | **partial** | the flagged write primitive is present and loads; this demonstrator writes a scratch global, so it does not itself falsify a victim read. End-to-end functional proof = `../harness/falsify.bpf.c` + a kfunc, run via `../harness/demo.sh` (not yet done). |

## How to read this — do not overclaim

- This is **not** a semantic defeat of helper-ID matching, and **not** a new malicious
  capability from kfuncs. The attack keeps the *same* flagged helper; it defeats the
  *tool's parser*. It works because `ebpfkit-monitor` vendors a 2021-era `ebpf-go` that
  cannot parse a `.ksyms` section.
- **A more robust detector defeats it:** one that **fails closed** (treats an unparseable
  object as suspicious) would flag it; one built on **modern libbpf/bpftool** would likely
  parse through and still report `bpf_probe_write_user`. So the finding is a
  tooling-robustness bug, not a fundamental hole.
- The durable structural point remains: kfunc calls carry **no helper ID**, so they are
  outside any helper-ID watch by construction — but since Idea A fails, that gap does not
  (today) yield a write primitive. The only working evasion here is the parser crash.

## Cross-detector check — does the second static detector (bpftool) reach the same path? **NO**

The evasion is specific to `ebpfkit-monitor`'s static ELF parse. `bpftool` works differently:
it loads the program and dumps the kernel's translated bytecode, so the `.ksyms` ELF quirk
never applies. Confirmed 2026-11-24 — after `bpftool prog load`, `bpftool prog dump xlated`
shows the flagged write in plain sight (and even names the kfuncs):

```
0: (85) call bpf_rcu_read_lock#226464
6: (85) call bpf_probe_write_user#-92096      <-- CAUGHT, despite the kfunc
7: (85) call bpf_rcu_read_unlock#226512
```

So against the project's detector suite the kfunc parser-poison **only evades
`ebpfkit-monitor`; `bpftool` catches it** (and is not blind to kfuncs either — it prints them
by name). This nails down that the evasion is a tool-robustness bug in one static ELF parser,
not a property of helper-based detection in general. Concrete defender takeaway: a
load-then-dump tool (bpftool) or a fail-closed static parser defeats it.

## Significance

The sharp, honest result: *helper-based static detection is semantically robust for this
behavior (you cannot drop the flagged write), yet operationally fragile (a benign kfunc
hides the flagged write from the analyzer).* Both halves belong in the write-up — the second
is a concrete, reproducible recommendation that such detectors must handle kfuncs/`.ksyms`
and fail closed.

## Reproduce

```sh
./run.sh            # Docker only; --privileged for the load step
```
