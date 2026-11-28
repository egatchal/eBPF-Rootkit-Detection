/*
 * rawtp_sched.bpf.c — BENIGN: read a scheduler event field at a raw_tracepoint with #113.
 * run-queue latency / scheduler-stats tools (e.g. runqlat) attach to sched raw tracepoints and
 * read the task/runqueue fields this way. Non-return attach; kernel telemetry only.
 * Probes the D3 any-attach-kread rule. Mirrors cred_walk (which also reads #113 at a raw_tp).
 * Classic-eBPF style; offsets elided.
 */
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
extern char runq_map[];

__attribute__((section("raw_tracepoint/sched_switch"), used))
int rawtp_sched(void *ctx)
{
	unsigned long prio = 0;
	bpf_probe_read_kernel(&prio, sizeof(prio), (char *)ctx + 0 /*elided*/);   /* 113 */
	unsigned int k = bpf_get_current_pid_tgid();                              /* 14  */
	bpf_map_update_elem(runq_map, &k, &prio, 0);                             /* 2   */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
