/*
 * self_watchdog.bpf.c — BENIGN supervisor / watchdog.
 *
 * Legitimate use of bpf_send_signal(_thread): a watchdog that kills its OWN
 * runaway worker when a policy trips (e.g. the worker process "worker1" exceeds
 * a budget). Sending SIGKILL/SIGTERM to a process you supervise is ordinary
 * process management — init systems, cgroup OOM killers, and profilers do it.
 * It signals only the opted-in worker and tampers with nothing else.
 *
 * Yet its bytecode calls bpf_send_signal(_thread) — the helpers a detector would
 * query for "kills/disables processes" (e.g. a rootkit disabling a security
 * agent). So the detector may FLAG it (false positive): the kill is the same
 * primitive whether the target is your own worker or an EDR.
 *
 * Classic-eBPF style; no vmlinux.h. IDs from UAPI enum bpf_func_id
 * (verified against ebpfkit-monitor/pkg/model/const.go):
 *   bpf_get_current_comm    =  16  (BpfGetCurrentComm)
 *   bpf_send_signal         = 109  (BpfSendSignal)
 *   bpf_send_signal_thread  = 117  (BpfSendSignalThread)
 *
 * Build:  clang -O2 -g -target bpf -c self_watchdog.bpf.c -o self_watchdog.bpf.o
 */

static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_send_signal)(unsigned int sig) = (void *)109;
static long (*bpf_send_signal_thread)(unsigned int sig) = (void *)117;

#define SIGTERM 15
#define SIGKILL 9

/* Only act on our own supervised worker. */
static int is_our_worker(void)
{
	char comm[16] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	const char want[8] = { 'w', 'o', 'r', 'k', 'e', 'r', '1', 0 };
	for (int i = 0; i < 8; i++)
		if (comm[i] != want[i])
			return 0;
	return 1;
}

/*
 * On a budget-exceeded hook for our worker, ask the kernel to terminate it.
 * Graceful first (thread SIGTERM), then hard (process SIGKILL) as the policy.
 */
__attribute__((section("perf_event/watchdog_tick"), used))
int reap_runaway_worker(void *ctx)
{
	if (!is_our_worker())
		return 0;
	bpf_send_signal_thread(SIGTERM);
	bpf_send_signal(SIGKILL);
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
