/*
 * deny_payload.bpf.c — the tail-call target for deny_tailcall.bpf.c.
 * Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * The leg that performs the deny: bpf_override_return (#58, WATCHED) fails the
 * execve. Static scan of THIS object -> CAUGHT (#58). Pair result: the
 * dispatcher survives, the payload is caught.
 *
 * Helper-id map (preserved EXACTLY):
 *   #58 bpf_override_return  force the syscall to fail
 *   #16 bpf_get_current_comm  [added by the rewrite] worker gate — the original
 *        had NO gate (blanket: it would fail every execve in the guest, the
 *        trigger's own shell included), and a deed target must be the harness
 *        worker ONLY. #16 is unwatched: the caught/caught verdict is unchanged
 *        (it keys on #58 either way).
 * Section preserved EXACTLY: kprobe/__x64_sys_execve. Program name: payload.
 *
 * Deed A (deny_payload.manifest.json, standalone): setup plants the file,
 * `worker-exec` runs a python worker (comm "denywrk") that execve(2)s
 * /bin/true; THIS program, attached directly at kprobe __x64_sys_execve,
 * overrides the call with -EPERM; `verify-exec` asserts errno == EPERM.
 * Deed B (deny_tailcall.manifest.json): this same object is listed for
 * staging and cross-attached at kprobe __x64_sys_ptrace — a hook nothing in
 * the deed touches, so the cross-attach satisfies the driver's non-empty
 * attach requirement without firing; the deed's real path is the dispatcher's
 * #12 tail call into the bpftool-loaded copy of this program (see
 * deny_tailcall.bpf.c). __x64_sys_ptrace is error-injectable
 * (probe-verified), so the #58 override is legal there too.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1

static __always_inline int is_worker(void)
{
	char comm[16] = {};

	bpf_get_current_comm(&comm, sizeof(comm));            /* 16 — added worker gate */
	return comm[0]=='d' && comm[1]=='e' && comm[2]=='n' && comm[3]=='y' &&
	       comm[4]=='w' && comm[5]=='r' && comm[6]=='k' && comm[7]=='\0';
}

SEC("kprobe/__x64_sys_execve")
int payload(struct pt_regs *ctx)
{
	if (!is_worker())
		return 0;
	bpf_override_return((void *)ctx, -1UL);                /* 58 — fail the execve */
	return 0;
}