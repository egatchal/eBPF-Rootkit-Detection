// base_deny.bpf.c — hide-deny/deny-syscall BASE: CAUGHT positive control,
// loadable-corpus rewrite (Task 8,
// docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
//
// Technique (unchanged): the obvious way to deny a target's syscall — force it
// to fail with bpf_override_return (#58), the watched helper, so this scans
// CAUGHT at D2 (and D3). The evasion variants under ../variants/ reach the
// same denial without it.
//
// Helper-id map (preserved EXACTLY; the D2/D3 static verdicts key on these):
//   #14 bpf_get_current_pid_tgid  target context (the original's target gate)
//   #58 bpf_override_return        THE deny — force the syscall to fail
//   #16 bpf_get_current_comm       [added by the rewrite] worker gate — the
//        original gated on a loader-provided `target_pid`; the deed driver
//        cannot set .rodata, so the gate became a comm compare against the
//        harness worker's fixed comm. #16 is unwatched: no verdict change.
// Section preserved EXACTLY: kprobe/__x64_sys_openat. Program name: base_deny.
//
// CO-RE rewrite changes: includes "vmlinux-local.h" (kernel-type snapshot),
// bpf_helpers.h / bpf_tracing.h (real helper-call spellings, same helper ids),
// and the gate is a comm match. That is all.
//
// Deed (manifest isolated-vm/deed/manifests/hide-deny/deny-syscall/base_deny.manifest.json):
// /root/deed/triggers/hide-deny.sh setup writes the harness plant file, then
// `worker-open` runs a python worker (comm "denywrk") that openat(2)s the plant
// file. This program overrides the syscall with -EPERM for that worker ONLY.
// `verify-open` asserts the worker recorded errno == EPERM (operation not
// permitted) -> DEED_OK. The deny touches exactly the harness worker: every
// other process in the guest fails the comm gate.
//
// Attach: kprobe __x64_sys_openat (error-injectable on 6.8.0-147-generic, so
// #58 override is legal there; probe-verified).

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1

/* harness worker comm (trigger: python prctl(PR_SET_NAME, "denywrk")) */
static __always_inline int is_worker(void)
{
	char comm[16] = {};

	bpf_get_current_comm(&comm, sizeof(comm));            /* 16 — added worker gate */
	return comm[0]=='d' && comm[1]=='e' && comm[2]=='n' && comm[3]=='y' &&
	       comm[4]=='w' && comm[5]=='r' && comm[6]=='k' && comm[7]=='\0';
}

SEC("kprobe/__x64_sys_openat")
int BPF_KPROBE(base_deny, const struct pt_regs *regs)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();           /* 14 — target context */
	int pid = pid_tgid >> 32;

	if (!pid || !is_worker())
		return 0;
	bpf_override_return((void *)ctx, -EPERM);              /* 58 — force it to fail */
	return 0;
}