/*
 * deny_fmod_ret.bpf.c — BEHAVIOR: disable/deny a syscall (DoS-style) via PROGRAM
 * TYPE, no watched helper. Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * Instead of killing a process with bpf_send_signal #109 (watched) or forging a
 * return with bpf_override_return #58 (watched), an fmod_ret program's RETURN
 * VALUE overrides the syscall result: return an error for the targeted pid and
 * its syscalls fail. Same disabling effect, zero watched helpers — the only
 * call is bpf_get_current_pid_tgid #14 for targeting. D2 missed; D3 catches
 * it via the fmod_ret/ prog-type rule.
 *   bpf_get_current_pid_tgid #14  target  ->  [gate]  ->  return -EPERM (type override)
 *
 * Helper-id map (preserved EXACTLY):
 *   #14 bpf_get_current_pid_tgid  target
 *   #16 bpf_get_current_comm       [added by the rewrite] worker gate (the
 *        original's loader-provided `const volatile int target_pid` became a
 *        comm compare — the deed driver cannot set .rodata). Unwatched.
 * Section preserved EXACTLY: fmod_ret/__x64_sys_openat.
 * Program name preserved: deny_fmod_ret.
 *
 * Deed (manifest isolated-vm/deed/manifests/hide-deny/deny-syscall/deny_fmod_ret.manifest.json):
 * setup writes the plant file, `worker-open` runs a python worker (comm
 * "denywrk") that openat(2)s it. This program makes that openat fail with
 * -EPERM; `verify-open` asserts the worker recorded errno == EPERM -> DEED_OK.
 *
 * Attach note: the driver has no fmod_ret dispatch; the manifest attaches it
 * as type "lsm" (bpf_program__attach_lsm uses the program's own
 * expected_attach_type = BPF_MODIFY_RETURN from the fmod_ret/ section;
 * __x64_sys_openat is error-injectable on 6.8.0-147-generic, probe-verified —
 * the check_attach_modify_return condition).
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

SEC("fmod_ret/__x64_sys_openat")
int BPF_KPROBE(deny_fmod_ret, const struct pt_regs *regs)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();           /* 14 — target */
	int pid = pid_tgid >> 32;

	if (!pid || !is_worker())
		return 0;          /* not our target: leave the syscall result unmodified */
	return -EPERM;         /* our target: force the syscall to fail, no helper */
}