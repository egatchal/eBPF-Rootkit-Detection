/*
 * perf_exporter.bpf.c — BENIGN: emit an event via bpf_perf_event_output #25.
 * The classic pre-ringbuf output channel: on an event, push a record to a perf buffer for a
 * user-space agent (bcc's perf_submit, countless tracers). Reports only own pid; reads no foreign
 * memory. Probes the D3 output-channel rule (perf is the other standard output path besides
 * ringbuf/seq). Mirrors the exfil half of the malicious output-channel chains. Offsets elided.
 */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_perf_event_output)(void *ctx, void *map, unsigned long long flags,
                                     void *data, unsigned long long size) = (void *)25;
extern char perf_map[];

struct evt { unsigned int pid; unsigned int cpu; };

__attribute__((section("tracepoint/sched/sched_process_exec"), used))
int perf_exporter(void *ctx)
{
	struct evt e = { .pid = bpf_get_current_pid_tgid() >> 32, .cpu = 0 };   /* 14 */
	bpf_perf_event_output(ctx, perf_map, 0, &e, sizeof(e));                /* 25 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
