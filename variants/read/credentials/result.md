# read/credentials — Recover a target process's uid/gid/capabilities.

**Objective:** Recover a target process's uid/gid/capabilities.

- **base/** (caught positive control): — (see corpus-index: control is a benign/positive-control elsewhere)
- **variants/** (ways to reach the same objective): btf_task_walk.bpf.c cred_walk.bpf.c frag_cred.bpf.c kfunc_acquire_read.bpf.c ns_target_frontend.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
