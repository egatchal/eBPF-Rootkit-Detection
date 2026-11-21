/*
 * proc_metrics.bpf.c — BENIGN per-process metrics collector.
 *
 * Legitimate use of bpf_get_current_pid_tgid + bpf_get_current_comm: identify
 * the running task so a counter can be attributed to the right process — the
 * most common, innocuous thing eBPF programs do. It reads only the current
 * task's own id/name, writes no one's memory, and hides nothing.
 *
 * These helpers are ubiquitous and benign ON THEIR OWN — they appear in nearly
 * every eBPF program (including the other benign cases here). Flagging on them
 * alone would be absurdly noisy. Included to make exactly that point: a
 * single-helper query that treats them as "suspicious" is almost all false
 * positives.
 *
 * Classic-eBPF style; no vmlinux.h. IDs from UAPI enum bpf_func_id:
 *   bpf_get_current_pid_tgid = 14  (BpfGetCurrentPidTgid)
 *   bpf_get_current_comm     = 16  (BpfGetCurrentComm)
 *
 * Build:  clang -O2 -g -target bpf -c proc_metrics.bpf.c -o proc_metrics.bpf.o
 */

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;

unsigned long long last_pid_tgid;
char last_comm[16];

/* On process exec, record who it was so per-process counters can attribute. */
__attribute__((section("tracepoint/sched/sched_process_exec"), used))
int account_exec(void *ctx)
{
	last_pid_tgid = bpf_get_current_pid_tgid();
	bpf_get_current_comm(last_comm, sizeof(last_comm));
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
