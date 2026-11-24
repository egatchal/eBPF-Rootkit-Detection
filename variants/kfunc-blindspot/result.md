# Result — kfuncs are a blind spot for the helper-based detector

**Status:** confirmed 2026-11-24 (`./probe.sh`, static analysis, WSL2 6.6 toolchain).

The 0/3 evasion results show the detector is robust *within the classic helper set*. This
experiment tests the frontier that the helper-enumeration flagged (see
`../../results/evasion-matrix.md`, Scope & limits): **kfuncs**, which are not helpers and are
not matched by the detector's helper-ID scan.

## What was tested

`kfunc_probe.bpf.c` calls one ordinary helper as a control (`bpf_get_current_pid_tgid`,
helper ID 14) and two kfuncs (`bpf_rcu_read_lock` / `bpf_rcu_read_unlock`). Disassembly
confirms the two call forms are different:

```
0: call 14                                  ← helper: ID in the call immediate
2: call -1   R_BPF_64_32 bpf_rcu_read_lock  ← kfunc: BTF-relocated symbol, no helper ID
3: call -1   R_BPF_64_32 bpf_rcu_read_unlock
```

## Result

Running `ebpfkit-monitor report` on the object:

```
fatal: couldn't parse asset /kfunc_probe.bpf.o: load BTF: data section .ksyms: missing size
```

**The detector does not merely miss the kfuncs — it fails to parse the whole object and
produces no report at all, not even the control helper (`bpf_get_current_pid_tgid`) it would
normally flag.** A single kfunc call (via the `.ksyms` section it introduces) makes the
program opaque to this static helper-based detector.

## Why it matters

- Helper-based static detection keys on the helper ID in a `call` immediate. kfuncs carry no
  helper ID, so this class of calls is outside the model by construction. Here it is worse
  than "unwatched": the object is unanalyzable, so the analyst gets **nothing**.
- In an automated pipeline this is a **fail-closed crash**; depending on how the pipeline
  treats a non-zero exit, it could become a silent **fail-open** (object waved through).
- Modern rootkits increasingly use kfuncs (the helper set is frozen; new kernel capability
  arrives as kfuncs), so this is a growing gap, not a corner case.

## Scope / caveats (do not overclaim)

- This is a property of **ebpfkit-monitor's vendored 2021-era `ebpf-go` parser**, which
  predates kfunc support — not proof that *all* helper-based detectors fail on kfuncs. The
  specific failure is on the `.ksyms` BTF datasec.
- A **modern** tool behaves differently — **confirmed 2026-11-24**: after loading, `bpftool
  prog dump xlated` shows the kfunc calls *by name* (`call bpf_rcu_read_lock#226464`). So the
  contrast is real: the old static ELF parser crashes, the current load-then-dump tool sees
  everything. Evidence in `../falsify-file-read/kfunc-evasion/result.md`.
- Not tested here: whether any kfunc provides a user/kernel **write** primitive (the other
  half of an actual evasion). This result is about detector *visibility*, not a new write.

## Reproduce

```sh
./probe.sh          # Docker only; builds detector + compiles the object + runs it
```
