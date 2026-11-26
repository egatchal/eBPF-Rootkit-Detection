/*
 * relay_a.bpf.c — EVASION (Pattern 6: N-stage relay, stage 1 of 3).
 * Generalizes producer/consumer to a chain of 3 programs, each doing ONE hop of a kernel walk
 * and one map write. Stage A: acquire the task and stash the pointer into map1.
 *   bpf_get_current_task #35  -> bpf_map_update_elem #2  (publish task* into map1)
 * No read of a kernel field happens here. Scans missed (only #35/#2). The full task->mm->args
 * walk exists ONLY across A -> B -> C; no single object holds more than one hop.
 * Catching needs multi-hop cross-object dataflow, not pairwise correlation.
 * Build: clang -O2 -g -target bpf -c relay_a.bpf.c -o relay_a.bpf.o
 */
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
unsigned long map1[64];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int relay_a(void *ctx)
{
	unsigned long k = 0, task = (unsigned long)bpf_get_current_task(); /* 35 */
	bpf_map_update_elem(map1, &k, &task, 0);                           /* 2  — stash task* */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
