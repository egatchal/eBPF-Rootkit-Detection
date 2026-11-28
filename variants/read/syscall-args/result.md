# read/syscall-args — Recover a path/arg/buffer passed to a syscall.

**Objective:** Recover a path/arg/buffer passed to a syscall.

- **base/** (caught positive control): read_chain.bpf.c 
- **variants/** (ways to reach the same objective): copy_from_user.bpf.c ptregs_deref.bpf.c read_g4.bpf.c read_k113.bpf.c read_k116.bpf.c read_str_only.bpf.c relay_a.bpf.c relay_b.bpf.c relay_c.bpf.c tailcall_dispatch.bpf.c tailcall_payload.bpf.c task_pt_regs_read.bpf.c timer_walk.bpf.c toctou_reader.bpf.c toctou_record.bpf.c zerocall_fexit.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
