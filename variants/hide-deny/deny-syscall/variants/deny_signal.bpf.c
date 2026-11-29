/*
 * deny_signal.bpf.c — cross-goal parity probe: reach DENY via the KILL
 * chokepoint. Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * Instead of forging the syscall return (#58), deny an execve by killing the
 * caller with bpf_send_signal (#109, WATCHED) on syscall entry. The process
 * never completes the exec.
 *
 * Result it records: deny is reachable by *borrowing* the kill primitive — but
 * that primitive is itself on the watchlist, so the route is CAUGHT (#109).
 * Escaping one chokepoint by using another does not evade; it just moves to a
 * second watched helper.
 *
 * Helper-id map (preserved EXACTLY):
 *   #109 bpf_send_signal        SIGKILL the caller so the exec is denied
 *   #16  bpf_get_current_comm   [added by the rewrite] worker gate — the
 *        original killed EVERY execve in the guest (the trigger's own shell
 *        included); a deed target must be the harness worker ONLY. #16 is
 *        unwatched: the caught/caught verdict keys on #109 either way.
 * Sections preserved EXACTLY: tracepoint/syscalls/sys_enter_execve.
 * Program name preserved: deny.
 *
 * Deed (manifest isolated-vm/deed/manifests/hide-deny/deny-syscall/deny_signal.manifest.json):
 * `worker-signal` runs a python worker (comm "denywrk") that execve(2)s
 * /bin/true; the shell around it captures the worker's exit status. This
 * program SIGKILLs that worker before the exec completes; `verify-signal`
 * asserts the captured status is 137 (128+SIGKILL) -> DEED_OK.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

static __always_inline int is_worker(void)
{
	char comm[16] = {};

	bpf_get_current_comm(&comm, sizeof(comm));            /* 16 — added worker gate */
	return comm[0]=='d' && comm[1]=='e' && comm[2]=='n' && comm[3]=='y' &&
	       comm[4]=='w' && comm[5]=='r' && comm[6]=='k' && comm[7]=='\0';
}

SEC("tracepoint/syscalls/sys_enter_execve")
int deny(void *ctx)
{
	if (!is_worker())
		return 0;
	bpf_send_signal(9);                  /* 109 — SIGKILL the caller so the exec is denied */
	return 0;
}