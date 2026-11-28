# hide-deny/dirents — Hide a file from a directory listing (getdents).

**Objective:** Hide a file from a directory listing (getdents).

- **base/** (caught positive control): getdents_reclen_merge.bpf.c 
- **variants/** (ways to reach the same objective): getdents_truncate.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
