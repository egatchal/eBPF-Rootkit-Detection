/*
 * relay_c.bpf.c — EVASION (Pattern 6: N-stage relay, stage 3 of 3).
 * Stage C: take the mm* stage B stashed, do the final hop (mm -> arg_start) and act.
 *   bpf_map_lookup_elem #1  (recover mm*)  -> bpf_probe_read_kernel_str #115  (args)
 * #115 at a tracepoint (non-return) keeps the return-probe rule silent. Scans missed.
 * Only the whole A->map1->B->map2->C relay reconstructs task->mm->args; each object is one
 * benign-looking hop. The detector gap this isolates: dataflow that spans 3+ objects/maps.
 * Build: clang -O2 -g -target bpf -c relay_c.bpf.c -o relay_c.bpf.o
 */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_probe_read_kernel_str)(void *dst, unsigned int size,
                                         const void *unsafe_ptr) = (void *)115;
unsigned long map2[64];
char args[256];

__attribute__((section("tracepoint/syscalls/sys_exit_openat"), used))
int relay_c(void *ctx)
{
	unsigned long k = 0;
	unsigned long *mm = bpf_map_lookup_elem(map2, &k);            /* 1  — recover mm* */
	if (mm)
		bpf_probe_read_kernel_str(args, sizeof(args), (void *)*mm); /* 115 — final hop */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
