# read/argv-env — Recover a target process's argv/environment.

**Objective:** Recover a target process's argv/environment.

- **base/** (caught control): base_argv.bpf.c ('#112' probe_read_user) -> CAUGHT@D2
- **variants/** (ways to reach the same objective): frag_args.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
