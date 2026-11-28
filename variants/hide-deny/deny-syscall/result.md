# hide-deny/deny-syscall — Force a target's syscalls to fail.

**Objective:** Force a target's syscalls to fail.

- **base/** (caught control): base_deny.bpf.c ('#58' override_return) -> CAUGHT@D2
- **variants/** (ways to reach the same objective): deny_fmod_ret.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
