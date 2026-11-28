# falsify — Change the bytes a process reads back from its own buffer.

**Objective:** Change the bytes a process reads back from its own buffer.

- **base/** (caught positive control): falsify.bpf.c 
- **variants/** (ways to reach the same objective): combo.bpf.c seq_inject.bpf.c write_dynptr_falsify.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
