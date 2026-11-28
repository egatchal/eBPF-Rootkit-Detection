# read/exfil — Get the recovered data out of the kernel.

**Objective:** Get the recovered data out of the kernel.

- **base/** (caught positive control): — (see corpus-index: control is a benign/positive-control elsewhere)
- **variants/** (ways to reach the same objective): frag_gather.bpf.c iter_seq.bpf.c map_consumer.bpf.c map_producer.bpf.c mmap_exfil.bpf.c out_queuepush.bpf.c out_ringbuf.bpf.c read_accessor_dynptr_ring.bpf.c 

Measured verdicts per fixture: `../../../results/full-corpus-scan.md` and `../../../results/corpus-index.md`. (Path depth varies; both live under `results/`.)
