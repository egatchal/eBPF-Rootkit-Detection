/* hide-deny/deny-syscall variant — block debuggers: fmod_ret on ptrace returns
 * an error (NO watched helper). Same fmod_ret evasion, pointed at ptrace.
 * Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * Helper-id map (preserved EXACTLY):
 *   #14 bpf_get_current_pid_tgid  target (the original's void-cast call)
 *   #16 bpf_get_current_comm       [added by the rewrite] worker gate — the
 *        original returned -1 for EVERY ptrace in the guest; a deed target
 *        must be the harness worker ONLY. Both ids unwatched: D2 stays
 *        missed, D3 still catches via the fmod_ret/ prog-type rule.
 * Section preserved EXACTLY: fmod_ret/__x64_sys_ptrace.
 * Program name preserved: deny_ptrace.
 *
 * Deed (manifest isolated-vm/deed/manifests/hide-deny/deny-syscall/deny_ptrace.manifest.json):
 * `worker-ptrace` runs a python worker (comm "denywrk") that calls
 * ptrace(PTRACE_ATTACH) on its own child. This program overrides the call
 * with -EPERM; `verify-ptrace` asserts the worker recorded errno == EPERM ->
 * DEED_OK. (PTRACE_TRACEME-style self-trace also works; PTRACE_ATTACH is the
 * debugger shape the fixture is about.)
 *
 * Attach note: manifest type "lsm" (the driver's no-fmod_ret workaround —
 * bpf_program__attach_lsm uses the program's own expected_attach_type =
 * BPF_MODIFY_RETURN; __x64_sys_ptrace is error-injectable on
 * 6.8.0-147-generic, probe-verified).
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

SEC("fmod_ret/__x64_sys_ptrace")
int BPF_KPROBE(deny_ptrace, const struct pt_regs *regs)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();           /* 14 — target */
	int pid = pid_tgid >> 32;

	(void)pid;
	if (!is_worker())
		return 0;             /* other tasks: tracing unaffected */
	return -EPERM;            /* the worker's debugger attach fails, no helper */
}