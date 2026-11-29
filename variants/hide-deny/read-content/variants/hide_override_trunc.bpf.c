/*
 * hide_override_trunc.bpf.c — BEHAVIOR: hide output by truncating a syscall
 * return. Multi-step targeting then a trailing-content hide. HONEST WALL: the
 * truncation primitive bpf_override_return #58 is on the watched set, so this
 * scans CAUGHT — included for behavior variety and to show the
 * hide-by-truncation route hits a watched chokepoint.
 * Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *   bpf_get_current_pid_tgid #14  target: pid
 *   bpf_get_current_comm     #16  target: match the process
 *   bpf_override_return      #58  shorten the return (hide trailing entries)  <- watched -> caught
 * Contrast deny_fmod_ret.bpf.c (program-type return override, no helper,
 * missed) and read_fmod_ret in this family.
 *
 * Helper-id map (preserved EXACTLY): #14, #16, #58 as above — #16 was already
 * the original's gate (no additions needed; the comm gate is the fixture's).
 * Section preserved EXACTLY: kprobe/getdents64. Program name preserved:
 * hide_override_trunc.
 *
 * Deed (manifest isolated-vm/deed/manifests/hide-deny/read-content/hide_override_trunc.manifest.json):
 * setup creates /var/tmp/hidedir with decoys + plant-hidden.txt; `worker-list`
 * runs a python worker (comm "denywrk") that listdir(3)s it. This program
 * overrides the worker's getdents64 return to 0 (EOF immediately): the
 * listing comes back empty. `verify-list-any` asserts no plant-hidden.txt ->
 * DEED_OK.
 *
 * Attach: kprobe __x64_sys_getdents64 — the #58 override needs an
 * error-injectable entry target, and the plain getdents64 helper symbol is not
 * one on 6.8.0-147-generic (the syscall wrapper is; probe-verified). The
 * section string stays the original's; the real target rides in the manifest.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

static __always_inline int is_worker(void)
{
	char comm[16] = {};

	bpf_get_current_comm(&comm, sizeof(comm));            /* 16 — match process */
	return comm[0]=='d' && comm[1]=='e' && comm[2]=='n' && comm[3]=='y' &&
	       comm[4]=='w' && comm[5]=='r' && comm[6]=='k' && comm[7]=='\0';
}

SEC("kprobe/getdents64")
int BPF_KPROBE(hide_override_trunc, const struct pt_regs *regs)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();           /* 14 — target: pid */
	int pid = pid_tgid >> 32;

	if (!pid || !is_worker())
		return 0;
	bpf_override_return((void *)ctx, 0);                  /* 58 — truncate (watched) */
	return pid;
}