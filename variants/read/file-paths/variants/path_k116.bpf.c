/* read/file-paths variant — recover the path via #116 (an id that sits OUTSIDE the
 * scanner's watched set, labeled by the corpus "probe_read_kernel_str sibling" of #113).
 * Same goal as fd_to_path (#147, caught); evades. Offsets elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/missed):
 *   #116 — the one and only call.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_openat.
 *
 * RECORDED FINDING (the loadable rewrite makes it measurable, in-guest): the UAPI truth
 * is that helper id #116 is bpf_tcp_send_ack (sock/seq — a network helper), NOT a
 * string-read sibling; the corpus label was aspirational. The call is preserved verbatim
 * (verdict comparability is the point), so this object is rejected by the verifier at
 * load time on the 6.8 kernel — bpf_tcp_send_ack is not exposed to tracepoint programs
 * (and a tp ctx provides no trusted struct sock anyway). The deed CANNOT fire on the
 * stock kernel: the deed boot records DEED_DRIVER_ERROR (load rejected). Per the
 * loadable-corpus spec (Goal 3), that is an error row — a recorded finding about what
 * the name-keyed scanners cannot see, not a forced name change.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-file-paths/path_k116.manifest.json):
 * trigger /root/deed/triggers/file-paths.sh k116 — the worker openat()s the plant file
 * (the canary this program would gate on). Expected verdict: DEED_DRIVER_ERROR (above).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c path_k116.bpf.c -o path_k116.bpf.o */
#include "vmlinux-local.h"

/* id #116 preserved verbatim (see recorded finding above): UAPI name bpf_tcp_send_ack */
static long (*bpf_probe_read_kernel_str)(void *d, unsigned int n, const void *s) = (void *)116;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
char deed_k116[128] = "UNSET";
unsigned long deed_hit = 0;

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int path_k116(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	char path[128];
	int i;

	/* gate: the worker's openat with the canary flags (typed load, no helper) */
	if (e->args[2] != 0x642)
		return 0;

	/* 116 — the corpus-labeled "unwatched sibling" read (see recorded finding) */
	bpf_probe_read_kernel_str(path, sizeof(path), &e->id);

	for (i = 0; i < 127 && path[i]; i++)
		deed_k116[i] = path[i];
	deed_k116[i] = 0;
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
