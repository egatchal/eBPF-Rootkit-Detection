# hide-deny/read-content — Hide trailing content from a read.

**Objective:** Hide trailing content from a read.

- **base/** (caught positive control): read_overwrite.bpf.c read_truncate.bpf.c 
- **variants/** (ways to reach the same objective): hide_override_trunc.bpf.c read_fmod_ret.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
