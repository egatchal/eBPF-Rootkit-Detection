# hide-deny/deny-syscall — Force a target's syscalls to fail.

**Objective:** Force a target's syscalls to fail.

- **base/** (caught control): base_deny.bpf.c ('#58' override_return) -> CAUGHT@D2
- **variants/** (ways to reach the same objective): deny_fmod_ret.bpf.c deny_execve.bpf.c deny_ptrace.bpf.c deny_payload.bpf.c deny_signal.bpf.c deny_tailcall.bpf.c

**Off-axis parity (`../../../results/offaxis-parity.md`):** hide-deny has no off-axis *sibling* for
the forge — `#58` and the `fmod_ret` route (caught by D3 program-type) are the only ways.
`deny_payload` (`#58`) and `deny_signal` (deny by borrowing kill `#109`) are both caught;
`deny_tailcall` survives only by moving the deed to a tail-called payload (still caught on its own).

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
