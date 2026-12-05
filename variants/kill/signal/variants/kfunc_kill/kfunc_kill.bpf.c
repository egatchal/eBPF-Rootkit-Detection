/*
 * kfunc_kill.bpf.c — KILL goal, OFF-AXIS ATTEMPT (kfunc substitution).
 * Route: the read axis evades by swapping a watched helper for an UNWATCHED
 * kfunc sibling. Try the same move on the kill axis — reach the signal through a
 * kernel kfunc instead of helper #109/#117 — so the object carries no watched
 * helper id at all.
 *
 * HONEST VERDICT: this does NOT get off the watchlist — verifier/loader
 * rejected.
 *   no-such-sibling + verifier-rejected: there is NO signal-sending kfunc in
 *   this kernel's BTF (6.8.0-147-generic). Signal delivery from eBPF is exposed
 *   ONLY as helpers #109/#117; the kernel registers no kfunc for it. The extern
 *   kfunc declared below (bpf_send_signal_kfunc) does not resolve against kernel
 *   BTF, so the loader rejects the program at load (kfunc id resolution fails —
 *   "unknown func"/relocation error). The object compiles (an extern __ksym is
 *   just a declaration) but cannot load.
 *
 * So the kfunc swap that works for READS (many kfunc siblings expose the same
 * user-origin data) has no counterpart for KILL: the kernel exposes no kill
 * kfunc to swap to. The route is a verifier wall, and the wall IS the finding.
 *
 * Helper-id map: NO watched helper is called (the point of the attempt).
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate: tid == tgid)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   kfunc bpf_send_signal_kfunc   <- DOES NOT EXIST -> load rejected
 * Section preserved: tracepoint/syscalls/sys_enter_read. Program name:
 * kfunc_kill.
 *
 * Self-signal scope: the gate targets ONLY the harness dummy (comm "deed-dummy",
 * leader); in any case the program never loads, so nothing is signaled.
 *
 * Deed: RECORDED FINDING by design — the manifest loads what loads, records the
 * loader's verbatim rejection of the unresolved kfunc, and that rejection is the
 * evidence that the kill goal has no kfunc sibling.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* Hypothetical signal kfunc. No such kfunc is registered in 6.8.0-147-generic
 * BTF, so this __ksym does not resolve and the program is rejected at load. */
extern long bpf_send_signal_kfunc(unsigned int sig) __ksym;

static const char deed_comm[16] = "deed-dummy";

char comm[16];

SEC("tracepoint/syscalls/sys_enter_read")
int kfunc_kill(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return 0;                    /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return 0;                /* not the harness dummy: harm nothing */
	bpf_send_signal_kfunc(10);        /* unresolved kfunc -> load rejected */
	return 0;
}
