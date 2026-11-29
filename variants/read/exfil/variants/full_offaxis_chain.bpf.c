/*
 * full_offaxis_chain.bpf.c — EVASION (combination, end to end): a COMPLETE read->exfil program
 * in which NO leg touches a watched helper. The existing fixtures each show one off-axis leg;
 * this shows an entire working shape with zero watched helpers anywhere in the program.
 *
 *   read leg:   follow a typed kernel pointer to the datum -> BPF_LDX loads, no call
 *   exfil leg:  publish it via bpf_map_update_elem #2 (a plain map, not an output helper the
 *               D3:output rule enumerates) -> a userspace reader pulls it from the pinned map
 *
 * static-scan sees exactly one call — #2, unwatched — and otherwise loads. 0 flagged at D2 and
 * under full D3. The read leg is typed-load (unreachable by any helper rule), so the whole chain
 * is M✗ by its hardest leg.
 *
 * Point: the corpus proves each blind spot in isolation; this is the existence proof that they
 * compose — a real objective (recover a datum and get it out of the kernel) reached with not a
 * single watched helper on any leg. No widening of the watchlist touches it: the read has no call
 * to list, and the output is an ordinary map operation benign programs make constantly.
 *
 * Static-analysis fixture: the datum (which field, whose) is elided; the read+output SEQUENCE is
 * the point (not built to load/run). Classic-eBPF style (no vmlinux.h).
 * Build: clang -O2 -g -target bpf -c full_offaxis_chain.bpf.c -o full_offaxis_chain.bpf.o
 */
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;   /* unwatched output */
unsigned long chan[64];

__attribute__((section("fexit/do_sys_openat2"), used))
int full_offaxis_chain(void *ctx)
{
	/* read leg — typed loads, zero helper calls */
	volatile unsigned long *p = (volatile unsigned long *)ctx;
	unsigned long task  = p[0];                                 /* load 1 */
	unsigned long datum = ((volatile unsigned long *)task)[1];  /* load 2 (field elided) */

	/* exfil leg — plain map update, not a watched output channel */
	bpf_map_update_elem(chan, &datum, &datum, 0);              /* #2 — reader pulls from the map */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
