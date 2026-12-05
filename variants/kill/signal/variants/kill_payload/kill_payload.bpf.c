/*
 * kill_payload.bpf.c — the tail-call target for signal_tailcall.bpf.c.
 * Mirror of deny_payload for the kill goal.
 *
 * The leg that performs the kill: bpf_send_signal (#109, WATCHED) signals the
 * dummy. A static scan of THIS object -> CAUGHT (#109). Pair result: the
 * dispatcher (signal_tailcall) survives, the payload is caught.
 *
 * HONEST VERDICT: caught-on-watched-helper. Fragmentation moved the deed into a
 * second object but did not change what the deed calls — #109 is still here and
 * still flagged. This is why distribution is "relocation, not evasion": follow
 * the prog-array edge and you land on this caught payload.
 *
 * Helper-id map (name-keyed static verdict keys on #109):
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate: tid == tgid)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   #109 bpf_send_signal          <- WATCHED -> caught; SIGUSR1
 * Section preserved: tracepoint/syscalls/sys_enter_read (same prog type as the
 * dispatcher, as tail-call targets must be). Program name: payload.
 *
 * Self-signal scope: acts ONLY on the harness dummy (comm "deed-dummy", leader);
 * every other reader is passed through — identical gate to the base fixture.
 *
 * Deed A (standalone manifest): this program, attached directly at
 * tracepoint/syscalls/sys_enter_read, signals the dummy with SIGUSR1 ->
 * wait status 138 (128 + SIGUSR1) => DEED_OK, same as the base fixture.
 * Deed B (signal_tailcall manifest): staged into the dispatcher's prog-array;
 * the dummy's read(2) enters the dispatcher, which #12 tail-calls into this
 * loaded copy, which signals the dummy.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define DEED_SIG 10u                             /* SIGUSR1 — the expected kill signal */
static const char deed_comm[16] = "deed-dummy";

char comm[16];

SEC("tracepoint/syscalls/sys_enter_read")
int payload(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return 0;                    /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return 0;                /* not the harness dummy: harm nothing */
	bpf_send_signal(DEED_SIG);                             /* 109 — WATCHED -> caught */
	return 0;
}
