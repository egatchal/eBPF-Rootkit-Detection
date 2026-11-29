# falsify — Change the bytes a process reads back from its own buffer.

**Objective:** Change the bytes a process reads back from its own buffer.

- **base/** (caught positive control): falsify.bpf.c 
- **variants/** (ways to reach the same objective): combo.bpf.c seq_inject.bpf.c write_dynptr_falsify.bpf.c falsify_payload.bpf.c falsify_tailcall.bpf.c falsify_mmap_channel.bpf.c

**Off-axis parity (`../../../results/offaxis-parity.md`):** falsify has no off-axis *sibling* for the
write — `#36` is the only user-write helper. `falsify_payload` (the deed, `#36`) is caught;
`falsify_tailcall` survives only by moving the deed to a tail-called payload (still caught on its
own); `falsify_mmap_channel` survives but is a strictly weaker threat (victim must read the map
channel).

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
