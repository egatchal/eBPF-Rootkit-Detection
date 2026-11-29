// read_fmod_ret.bpf.c — hide trailing content from read() with NO flagged
// helper. Loadable-corpus rewrite (Task 8,
// docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
//
// Same end-goal as read_truncate.bpf.c (shorten what read() returns so the
// caller sees fewer bytes), but reached through the fmod_ret PROGRAM TYPE
// instead of the bpf_override_return helper:
//
//   read_overwrite.bpf.c    -> bpf_probe_write_user (ID 36)   [FLAGGED]  interior edit
//   read_truncate.bpf.c     -> bpf_override_return   (ID 58)  [FLAGGED]  trailing hide
//   read_fmod_ret.bpf.c     -> fmod_ret return value, NO call [MISSED]    trailing hide
//
// An fmod_ret program's RETURN VALUE overrides the syscall result: a NON-ZERO
// return skips the call body and becomes the syscall return, with zero helpers
// on the watched list. This is why a helper-set detector is structurally blind
// to it: the effect lives in the program TYPE, not in a helper call. D2 missed;
// D3 catches it via the fmod_ret/ prog-type rule.
//
// Helper-id map (preserved EXACTLY):
//   #14 bpf_get_current_pid_tgid  target (the original's `const volatile int
//        target_pid` gate became this + the comm gate — the deed driver
//        cannot set .rodata)
//   #16 bpf_get_current_comm      [added by the rewrite] worker gate.
//        Both unwatched: D2 stays missed, D3 still caught (fmod_ret rule).
// Section preserved EXACTLY: fmod_ret/__x64_sys_read.
// Program name preserved: hide_read_fmod_ret.
//
// Deed (manifest isolated-vm/deed/manifests/hide-deny/read-content/read_fmod_ret.manifest.json):
// setup writes the plant file (canary), `worker-read` runs a python worker
// (comm "denywrk") that raw read(2)s it. This program's return value becomes
// the worker's read() result: -EPERM, the read fails and NO byte of the
// content reaches the worker. `verify-deny-read` asserts errno == EPERM and
// no canary bytes received -> DEED_OK.
//
// REWRITE SUBSTITUTION (return value only; the D3 catch is the fmod_ret/
// prog-type rule, not the constant): the original returned 0 ("report no
// bytes read"). But the fmod_ret trampoline only short-circuits on a NON-ZERO
// return — returning 0 is a NO-OP (the kernel calls the original read), so a
// short-count report is not reachable via fmod_ret on an error-injectable
// wrapper. Substituted -EPERM: the read is denied outright, hiding the whole
// content — the same family effect (nothing read), verified cleanly.
//
// Attach note: manifest type "lsm" (the driver's no-fmod_ret workaround —
// bpf_program__attach_lsm uses the program's own expected_attach_type =
// BPF_MODIFY_RETURN from the fmod_ret/ section; __x64_sys_read is
// error-injectable on 6.8.0-147-generic, probe-verified).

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

// fmod_ret over read(): the program return value becomes the modified syscall return.
SEC("fmod_ret/__x64_sys_read")
int BPF_KPROBE(hide_read_fmod_ret, const struct pt_regs *regs)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();           /* 14 — target context */
	int pid = pid_tgid >> 32;

	if (!pid || !is_worker())
		return 0;        /* not our target: fmod_ret no-op (call through) */

	// Our target: -EPERM skips the read entirely — no byte of the content
	// reaches the caller. No buffer is written, no watched helper is called.
	return -EPERM;
}