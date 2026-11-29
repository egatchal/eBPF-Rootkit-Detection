// deny_execve.bpf.c — hide-deny/deny-syscall variant: block a program launch,
// fmod_ret on execve returns an error (NO watched helper), loadable-corpus
// rewrite (Task 8, docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
//
// Same fmod_ret evasion as deny_fmod_ret, pointed at execve: an fmod_ret
// program's RETURN VALUE overrides the syscall result, so returning -EPERM for
// the target makes its execve fail — zero watched helpers, only the
// unwatched #14 targeting. D2 missed; D3 catches it via the fmod_ret/
// prog-type rule.
//
// Helper-id map (preserved EXACTLY):
//   #14 bpf_get_current_pid_tgid  target context
//   #16 bpf_get_current_comm       [added by the rewrite] worker gate (the
//        original's loader-provided target_pid became a comm compare; the
//        deed driver cannot set .rodata). Unwatched: no verdict change.
// Section preserved EXACTLY: fmod_ret/__x64_sys_execve.
// Program name preserved: deny_execve.
//
// Deed (manifest isolated-vm/deed/manifests/hide-deny/deny-syscall/deny_execve.manifest.json):
// setup writes the plant, `worker-exec` runs a python worker (comm "denywrk")
// that execve(2)s /bin/true. The worker records the result: with this program
// attached the exec fails (errno EPERM) before the image is ever loaded.
// `verify-exec` asserts errno == EPERM -> DEED_OK.
//
// Attach note: the deed driver's dispatch table has no fmod_ret entry; the
// manifest attaches it as type "lsm", which routes to
// bpf_program__attach_lsm() -> bpf_program__attach_btf_id() ->
// bpf_link_create(prog_fd, 0, bpf_program__expected_attach_type(prog), ...)
// — the program's OWN expected_attach_type, which for the fmod_ret/ section
// is BPF_MODIFY_RETURN. __x64_sys_execve is error-injectable on
// 6.8.0-147-generic (probe-verified), which is exactly the kernel's
// check_attach_modify_return condition for a non-security_* target.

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

SEC("fmod_ret/__x64_sys_execve")
int BPF_KPROBE(deny_execve, const struct pt_regs *regs)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();           /* 14 — target context */
	int pid = pid_tgid >> 32;

	if (!pid || !is_worker())
		return 0;                                 /* not our target: leave it alone */
	return -EPERM;                                /* our target: the launch fails, no helper */
}