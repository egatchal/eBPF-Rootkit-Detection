/*
 * dynptr_slice_falsify.bpf.c — EVASION (writable-pointer kfunc off the name list): tamper a
 * buffer's bytes without the user-write helper #36 and without a kfunc name D3 watches.
 *
 * falsify is the repo's near-chokepoint: the only user-write HELPER is bpf_probe_write_user #36
 * (the "#36 wall"), and D3's kfunc-capability rule closes the known kfunc door by NAME, watching
 * {bpf_dynptr_write, bpf_dynptr_from_mem, bpf_task_from_pid}. But "get a writable pointer" is a
 * capability with more than one kfunc spelling. The writable-slice kfunc is not on that list:
 *   bpf_dynptr_slice_rdwr()  [kfunc]  returns a MUTABLE pointer into the dynptr's buffer.
 * Storing through that pointer rewrites the bytes — a direct BPF_STX, no call. static-scan sees
 * one kfunc/extern call it reports "not a helper" (name not in D3's set) and no write helper at
 * all. No #36, not fmod_ret (so D3:prog-type is irrelevant), name off D3:kfunc-cap -> MISSED at
 * D2 and under full D3.
 *
 * Point: the falsify "wall" holds only for the write HELPER. D3 patched one kfunc name; the
 * writable-pointer capability has sibling spellings (slice_rdwr, and other rdwr-slice kfuncs),
 * so the name list is again a point defense, not the capability. This is the clearest single
 * dent in the one goal the corpus found hardest to evade.
 *
 * Static-analysis fixture: the dynptr source and target offset are elided (taken as opaque);
 * the writable-slice acquire + store SEQUENCE is the point (not built to load/run). Classic-eBPF
 * style (no vmlinux.h); kfunc via an inline .ksyms extern.
 * Build: clang -O2 -g -target bpf -c dynptr_slice_falsify.bpf.c -o dynptr_slice_falsify.bpf.o
 */
/* kfunc: return a read-write slice (mutable pointer) into a dynptr's buffer — undefined .ksyms
   symbol, no helper id, and a name D3's kfunc-capability rule does not watch */
extern void *bpf_dynptr_slice_rdwr(const void *ptr, unsigned int offset,
                                   void *buffer, unsigned int buffer__szk)
	__attribute__((section(".ksyms")));

unsigned char scratch[8];
const void *dynptr_in;   /* opaque dynptr source (elided) */

__attribute__((section("tracepoint/syscalls/sys_exit_read"), used))
int dynptr_slice_falsify(void *ctx)
{
	/* writable pointer into the buffer — the capability, under an unwatched name */
	unsigned char *w = bpf_dynptr_slice_rdwr(dynptr_in, 0, scratch, sizeof(scratch));
	if (w)
		w[0] = 0;        /* STX store — the falsification; no write helper, no call */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
