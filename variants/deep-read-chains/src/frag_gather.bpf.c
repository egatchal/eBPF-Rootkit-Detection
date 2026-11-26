/*
 * frag_gather.bpf.c — EVASION (Pattern 7: scatter/gather, gather 3 of 3).
 * Assembles the full record from the per-field fragments the producers wrote. Does NO read of
 * kernel memory itself — only map reads of slots already populated.
 *   bpf_map_lookup_elem #1 (rec.args)  ;  #1 (rec.cred)  -> combine -> act
 * Scans missed (only #1). The point of the trio: no single scanned object performs a
 * meaningful read; the complete record exists only after the gather joins fragments from
 * frag_args + frag_cred. Catching needs the scanner to AGGREGATE partial reads keyed on a
 * shared record across objects.
 * Build: clang -O2 -g -target bpf -c frag_gather.bpf.c -o frag_gather.bpf.o
 */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
unsigned long rec[8];
unsigned long assembled_args, assembled_cred;

__attribute__((section("tracepoint/syscalls/sys_exit_openat"), used))
int frag_gather(void *ctx)
{
	unsigned long ka = 0, kc = 1;
	unsigned long *a = bpf_map_lookup_elem(rec, &ka);  /* 1 — rec.args fragment */
	unsigned long *c = bpf_map_lookup_elem(rec, &kc);  /* 1 — rec.cred fragment */
	if (a) assembled_args = *a;
	if (c) assembled_cred = *c;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
