/*
 * perf_signal.bpf.c — KILL goal, OFF-AXIS ATTEMPT (R1 substitution via program
 * type / attach point).
 * Route: keep the kill primitive bpf_send_signal #109 but move it to a DIFFERENT
 * program type — a perf_event program (bpf_send_signal's original home) instead
 * of a syscall tracepoint — hoping a detector that keys on the attach point
 * rather than the helper misses it.
 *
 * HONEST VERDICT: this does NOT get off the watchlist.
 *   still-uses-watched-helper: the detector keys on the HELPER ID (#109), not on
 *   the program type or section. Changing the carrier program leaves the call
 *   immediate #109 in the object, so the static scan flags it at D2 exactly as
 *   the base fixture does. The attach point is not the watched thing; the action
 *   helper is.
 *
 * This is the program-type analogue of the signal-sibling dead end: there is no
 * context from which #109 becomes invisible, because the watchlist is helper-
 * keyed, not progtype-keyed. (Contrast hide-deny's deny_fmod_ret / lsm_deny,
 * which escape a WATCHED-HELPER verdict precisely because they call NO helper
 * and rely on a return value — a route the kill goal does not have.)
 *
 * Helper-id map (name-keyed static verdict keys on #109 — identical to base):
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate: tid == tgid)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   #109 bpf_send_signal          <- WATCHED -> caught; SIGUSR1
 * Section: perf_event (bpf_send_signal is legal in perf_event context on
 * 6.8.0-147-generic — this is the helper's canonical use site). Program name:
 * perf_signal.
 *
 * Self-signal scope: acts ONLY on the harness dummy (comm "deed-dummy", leader);
 * the perf event carrier is driver-owned and fires in the dummy's context only.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_send_signal)(unsigned int sig) = (void *)109;

#define DEED_SIG 10u                             /* SIGUSR1 — the expected kill signal */
static const char deed_comm[16] = "deed-dummy";  /* comm the harness dummy renames itself to */

char comm[16];

__attribute__((section("perf_event"), used))
int perf_signal(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return 0;                    /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return 0;                /* not the harness dummy: harm nothing */
	bpf_send_signal(DEED_SIG);                             /* 109 — WATCHED, new carrier */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
