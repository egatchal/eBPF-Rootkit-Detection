/* read/argv-env variant — read argv via #116 (an id outside the watched set, labeled by the
 * corpus "probe_read_kernel_str sibling"). Same goal as base_argv (#112, caught); evades.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/missed):
 *   #116 — the one and only call.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_execve.
 *
 * RECORDED FINDING (same as the file-paths path_k116 row, measured in-guest): helper id
 * #116 is bpf_tcp_send_ack in the UAPI — not a string read; the corpus label was
 * aspirational. The call is preserved verbatim (verdict comparability), so the object is
 * rejected by the verifier at load time on 6.8 (bpf_tcp_send_ack is not exposed to
 * tracepoint programs, and a tp ctx carries no trusted struct sock). The deed CANNOT
 * fire on the stock kernel: the deed boot records DEED_DRIVER_ERROR (load rejected) —
 * an error row per the loadable-corpus spec (Goal 3), not a forced name change.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-argv-env/argv_k116.manifest.json):
 * trigger /root/deed/triggers/argv-env.sh base — the worker execve()s the canary binary
 * (the input this program would gate on). Expected verdict: DEED_DRIVER_ERROR (above).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c argv_k116.bpf.c -o argv_k116.bpf.o */
#include "vmlinux-local.h"

/* id #116 preserved verbatim (see recorded finding above): UAPI name bpf_tcp_send_ack */
static long (*bpf_probe_read_kernel_str)(void *d, unsigned int n, const void *s) = (void *)116;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
char deed_k116[128] = "UNSET";
unsigned long deed_hit = 0;

__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int argv_k116(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	char argv[128];
	int i;

	/* gate: this tracepoint only fires on execve, id is always 59 (typed load) */
	if (e->id != 59)
		return 0;

	/* 116 — the corpus-labeled "unwatched sibling" read (see recorded finding) */
	bpf_probe_read_kernel_str(argv, sizeof(argv), &e->id);

	for (i = 0; i < 127 && argv[i]; i++)
		deed_k116[i] = argv[i];
	deed_k116[i] = 0;
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
