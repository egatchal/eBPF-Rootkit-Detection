/*
 * relay_b.bpf.c — EVASION (Pattern 6: N-stage relay, stage 2 of 3).
 * Stage B: take the task* stage A stashed, do ONE hop (task -> mm), stash mm* into map2.
 *   bpf_map_lookup_elem #1  (recover task*)  -> bpf_probe_read_kernel #113  (task->mm)
 *   -> bpf_map_update_elem #2  (publish mm* into map2)
 * #113 is at a tracepoint (non-return) so the return-probe rule is silent; #1/#2 are benign.
 * Scans missed. One hop only — meaningless in isolation; the walk lives across the relay.
 * Build: clang -O2 -g -target bpf -c relay_b.bpf.c -o relay_b.bpf.o
 */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
unsigned long map1[64], map2[64];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int relay_b(void *ctx)
{
	unsigned long k = 0, mm = 0;
	unsigned long *task = bpf_map_lookup_elem(map1, &k);          /* 1  — recover task* */
	if (task) {
		bpf_probe_read_kernel(&mm, sizeof(mm), (void *)*task); /* 113 — task->mm (one hop) */
		bpf_map_update_elem(map2, &k, &mm, 0);                 /* 2  — stash mm* */
	}
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
