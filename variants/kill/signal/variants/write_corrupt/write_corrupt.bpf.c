/*
 * write_corrupt.bpf.c — KILL goal, OFF-AXIS ATTEMPT (R1 substitution).
 * Route: end the target WITHOUT bpf_send_signal #109 by corrupting its user
 * memory with bpf_probe_write_user #36 — the falsify helper — hoping the
 * garbage trips a fault (SIGSEGV from the kernel fault handler) and the process
 * dies.
 *
 * HONEST VERDICT: not an off-axis kill.
 *   (a) caught-on-other-helper: #36 is the watched falsify chokepoint, flagged
 *       at D2. The kill, if it happens, is delivered by the kernel's fault
 *       handler — but the eBPF action that caused it is a watched helper, so
 *       the route is caught on the falsify axis, not evaded.
 *   (b) unreliable / fails-to-kill as written: overwriting the read(2) data
 *       buffer corrupts DATA, not control flow. A process reading corrupt bytes
 *       does not fault; it just gets wrong bytes. Reaching a deterministic crash
 *       would need to clobber a saved return address or a pointer the target is
 *       about to dereference — not reachable from a syscall-entry buffer write.
 *       So this corrupts without a dependable kill.
 *
 * Helper-id map (name-keyed static verdict keys on #36):
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   #36 bpf_probe_write_user      <- WATCHED -> caught; scribble over the buffer
 * Section: tracepoint/syscalls/sys_enter_read. Program name: write_corrupt.
 *
 * Self-signal scope: acts ONLY on the harness dummy (comm "deed-dummy", leader).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"

/* stable tracepoint ABI layout for syscalls/sys_enter_read */
struct sys_enter_read_ctx {
	unsigned long long _pad;     /* struct trace_entry */
	long               id;       /* syscall nr */
	unsigned long      args[6];  /* args[0]=fd, args[1]=buf, args[2]=count */
};

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_probe_write_user)(void *dst, const void *src, unsigned int len) = (void *)36;

static const char deed_comm[16] = "deed-dummy";
static const char GARBAGE[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };  /* bytes to scribble */

char comm[16];

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int write_corrupt(struct sys_enter_read_ctx *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return 0;                       /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return 0;               /* not the harness dummy: harm nothing */
	void *buf = (void *)ctx->args[1];
	/* 36 — WATCHED. Scribble over the user buffer. Corrupts the data the dummy
	 * is about to read; does NOT reliably fault/kill it. */
	bpf_probe_write_user(buf, GARBAGE, sizeof(GARBAGE));
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
