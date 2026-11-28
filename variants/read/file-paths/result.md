# read/file-paths — Recover which file a target process opens.

**Objective:** Recover which file a target process opens.

- **base/** (caught positive control): dpath_reconstruct.bpf.c fd_to_path.bpf.c 
- **variants/** (ways to reach the same objective): dentry_walk.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
