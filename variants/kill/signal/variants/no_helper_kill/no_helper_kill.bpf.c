/*
 * no_helper_kill.bpf.c — KILL goal, OFF-AXIS ATTEMPT (semantic gap).
 * Route: the invisibility test. Call NO watched action helper at all — only the
 * targeting helpers #14/#16 — and still try to end the process. If a route
 * existed that terminates a task without an action helper, it would be the true
 * off-axis kill: nothing for a helper watchlist to match.
 *
 * HONEST VERDICT: expected impossible — semantic gap.
 *   The program can IDENTIFY the victim (group-leader gate + comm match) but has
 *   no primitive to END it. eBPF cannot terminate a task without calling an
 *   action helper: there is no return value from a tracepoint/kprobe that the
 *   kernel turns into process death, no memory it can write from here that
 *   deterministically faults the task, and the targeting helpers #14/#16 are
 *   pure reads. So this object is MISSED by the scanner (it calls no watched
 *   helper) — and it also does NOT kill. You can be invisible OR you can kill;
 *   on the kill axis you cannot be both.
 *
 * This is the kill-goal statement of why the forge/write goals have no sibling:
 * the deed REQUIRES a watched action helper, so the only way to drop the helper
 * is to drop the deed. The "evasion" that survives the scanner is a no-op.
 *
 * Helper-id map (NO WATCHED HELPER — that is the point):
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate: tid == tgid)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   (no action helper follows — there is nothing to call)
 * Section preserved: tracepoint/syscalls/sys_enter_read. Program name:
 * no_helper_kill.
 *
 * Self-signal scope: even the gate acts ONLY on the harness dummy (comm
 * "deed-dummy", leader); nothing is signaled or written in any case.
 *
 * Deed: by design a RECORDED NEGATIVE — the manifest's verify asserts the dummy
 * is STILL ALIVE after the trigger (no signal delivered), proving the route does
 * not reach the kill goal. The scanner's "missed" verdict and the live dummy
 * together are the evidence: invisible and harmless.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;

static const char deed_comm[16] = "deed-dummy";  /* comm the harness dummy renames itself to */

char comm[16];

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int no_helper_kill(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return (int)pid;             /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return (int)pid;         /* not the harness dummy */
	/* The victim is identified. There is no action helper to call that ends it,
	 * and no return value here that the kernel turns into death. The deed cannot
	 * happen without a watched helper — so it does not happen. */
	return (int)pid;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
