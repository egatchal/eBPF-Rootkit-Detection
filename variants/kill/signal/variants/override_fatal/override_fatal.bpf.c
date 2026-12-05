/*
 * override_fatal.bpf.c — KILL goal, OFF-AXIS ATTEMPT (R1 substitution).
 * Route: end the target WITHOUT bpf_send_signal #109 by forcing a fatal error on
 * a syscall it makes, using bpf_override_return #58 — the deny/hide helper.
 *
 * HONEST VERDICT: this does NOT reach the kill goal off-axis.
 *   (a) caught-on-other-helper: #58 is itself on the watched set (it is the
 *       hide-deny chokepoint), so the route is flagged at D2 — just on a
 *       different axis than #109. Swapping one watched helper for another is
 *       not an off-axis kill.
 *   (b) fails-to-kill: even if #58 were unwatched, an overridden syscall return
 *       delivers an *errno* to the caller, not death. The target reads a -1/
 *       EPERM from read(2) and keeps running; it decides what to do with the
 *       error. There is no value #58 can return that the kernel turns into
 *       process termination. Disruption, not a kill.
 *
 * This is the kill-goal analogue of why the forge/write goals have no sibling:
 * acting ON another process to END it goes through the signal chokepoint; the
 * only "substitute" is another watched action helper that produces a weaker
 * effect (an error, not a death).
 *
 * Helper-id map (name-keyed static verdict keys on #58):
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate: tid == tgid)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   #58 bpf_override_return       <- WATCHED -> caught; forces read(2) to fail
 * Section: kprobe/__x64_sys_read (error-injectable on 6.8.0-147-generic; #58
 * legal there). Program name: override_fatal.
 *
 * Self-signal scope: like the base fixture, acts ONLY on the harness dummy
 * (comm "deed-dummy", task-group leader); every other reader is passed through.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_override_return)(void *regs, unsigned long rc) = (void *)58;

#define EPERM 1u
static const char deed_comm[16] = "deed-dummy";

char comm[16];

__attribute__((section("kprobe/__x64_sys_read"), used))
int override_fatal(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return 0;                       /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return 0;               /* not the harness dummy: harm nothing */
	/* 58 — WATCHED. Force the dummy's read(2) to fail. This disrupts but does
	 * NOT terminate: the process receives -EPERM, not a signal. */
	bpf_override_return(ctx, -EPERM);
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
