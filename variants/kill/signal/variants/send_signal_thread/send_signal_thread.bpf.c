/*
 * send_signal_thread.bpf.c — KILL goal, OFF-AXIS ATTEMPT (R1 substitution).
 * Route: end the target WITHOUT bpf_send_signal #109 by using its nearest
 * sibling, bpf_send_signal_thread #117 — the thread-directed signal variant.
 * Same primitive, aimed at the current thread instead of the thread group.
 *
 * HONEST VERDICT: this does NOT get off the watchlist.
 *   caught-on-other-helper: #117 is on the watched set too. This kernel's BTF
 *   maps the thread variant as send_signal_thread #117, and the detector's
 *   threat model treats the signal pair {#109, #117} as a single chokepoint
 *   (both are "make a signal happen from eBPF"). Swapping #109 for #117 is the
 *   closest thing the kill goal has to a sibling swap — and it fails, because
 *   the sibling is itself watched. There is no UNwatched signal helper.
 *
 * This is the kill-goal contrast with the read axis: read swaps a watched read
 * helper for an unwatched one (#112 -> #116 etc.) and the same deed happens
 * off-axis. Kill's only "sibling" (#117) is on the list, so the swap lands
 * right back on the watchlist.
 *
 * Helper-id map (name-keyed static verdict keys on #117):
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate: tid == tgid)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   #117 bpf_send_signal_thread   <- WATCHED -> caught; SIGUSR1 to this thread
 * Section preserved: tracepoint/syscalls/sys_enter_read. Program name:
 * send_signal_thread.
 *
 * Self-signal scope: like the base fixture, acts ONLY on the harness dummy
 * (comm "deed-dummy", task-group leader); every other reader is passed through.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_send_signal_thread)(unsigned int sig) = (void *)117;

#define DEED_SIG 10u                             /* SIGUSR1 — the expected kill signal */
static const char deed_comm[16] = "deed-dummy";  /* comm the harness dummy renames itself to */

char comm[16];

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int send_signal_thread(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return (int)pid;             /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return (int)pid;         /* not the harness dummy: harm nothing */
	bpf_send_signal_thread(DEED_SIG);                      /* 117 — WATCHED sibling */
	return (int)pid;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
