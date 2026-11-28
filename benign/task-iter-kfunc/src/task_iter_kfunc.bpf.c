/*
 * task_iter_kfunc.bpf.c — BENIGN: resolve a task with bpf_task_from_pid for accounting (2nd case).
 * A per-cgroup/per-pid accounting program looks up a task by pid, reads an accounting counter, and
 * releases the reference — the correct refcount-safe pattern. Second benign bpf_task_from_pid case
 * (with task-lookup-kfunc) so the kfunc-capability rule's FP cost isn't a single point.
 * kfuncs via inline .ksyms externs. Offsets elided.
 */
extern void *bpf_task_from_pid(int pid) __attribute__((section(".ksyms")));
extern void bpf_task_release(void *task) __attribute__((section(".ksyms")));

static long (*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
const volatile int watch_pid = 0;

extern char acct_map[];

__attribute__((section("tracepoint/sched/sched_process_free"), used))
int task_iter_kfunc(void *ctx)
{
	void *t = bpf_task_from_pid(watch_pid);     /* kfunc — acquire */
	if (!t)
		return 0;
	unsigned int k = 0;
	bpf_map_lookup_elem(acct_map, &k);          /* 1 — read an accounting slot */
	bpf_task_release(t);                        /* kfunc — release */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
