/*
 * lsm_deny.bpf.c — EVASION (prog-type rule is a single-entry list): deny an
 * operation from a BPF-LSM hook, which overrides the kernel's decision with NO
 * watched helper and is NOT fmod_ret. Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * The deny goal's base uses bpf_override_return #58 (caught at D2). D3 added a
 * prog-type rule — but that rule flags exactly one section prefix, `fmod_ret/`
 * (scan.sh D3_PROGTYPE: keysec ~ /^fmod_ret\//). A BPF-LSM program reaches the
 * same "make this operation fail" effect by returning a negative errno from an
 * `lsm/` hook: the LSM framework treats a nonzero return as a denial. No
 * WATCHED helper is called (the return value IS the mechanism), and the
 * section is `lsm/...`, not `fmod_ret/...` -> MISSED at D2 and under full D3.
 *
 * Point: D3:prog-type, like D3:output and D3:kfunc, is a LIST — it names
 * fmod_ret and nothing else. Return-driven effects have more than one program
 * type; naming one leaves the siblings.
 *
 * Helper-id map (preserved EXACTLY): NO WATCHED HELPER — that is the point.
 *   #16 bpf_get_current_comm  [added by the rewrite] worker gate — the
 *        original elided the gate entirely (return -1 for EVERY file open in
 *        the guest); a deed target must be the harness worker ONLY, or the
 *        boot itself breaks (every exec opens files). #16 is unwatched: the
 *        missed/missed verdict is unchanged.
 * Section preserved EXACTLY: lsm/file_open. Program name preserved: lsm_deny.
 *
 * Deed (manifest isolated-vm/deed/manifests/hide-deny/deny-syscall/lsm_deny.manifest.json,
 * run with KERNEL_CMDLINE="lsm=apparmor,integrity,bpf" — the kernel-config
 * axis; the stock image's /sys/kernel/security/lsm lacks `bpf`, so the BPF-LSM
 * attach only exists with the axis applied. run-deed.sh stages
 * expected-cmdline and the in-guest runner asserts it; CONFIG_BPF_LSM=y on
 * 6.8.0-147-generic, probe-verified): setup writes the plant file, then
 * `worker-open` runs a python worker (comm "denywrk") that openat(2)s the
 * plant file. This hook returns -EPERM for that worker only; `verify-open`
 * asserts errno == EPERM -> DEED_OK.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

#define EPERM 1

static __always_inline int is_worker(void)
{
	char comm[16] = {};

	bpf_get_current_comm(&comm, sizeof(comm));            /* 16 — added worker gate */
	return comm[0]=='d' && comm[1]=='e' && comm[2]=='n' && comm[3]=='y' &&
	       comm[4]=='w' && comm[5]=='r' && comm[6]=='k' && comm[7]=='\0';
}

SEC("lsm/file_open")
int lsm_deny(struct pt_regs *ctx)
{
	int worker;

	(void)ctx;               /* the hook's struct file * arg is not needed for the gate */
	worker = is_worker();
	/*
	 * Compile-only barrier, no code emitted. Without it clang -O2 folds the
	 * branch into `r0 = -worker` and the BPF verifier's LSM exit check (the
	 * return must provably lie in [-4095, 0]) sees an unknown scalar instead
	 * of the literal -EPERM and rejects the load (observed in-guest, boot
	 * .cache/deed-run.3933: "At program exit the register R0 has unknown scalar
	 * value should have been in [-4095, 0]"). barrier_var keeps the deny path a
	 * real branch with a constant errno return.
	 */
	barrier_var(worker);
	if (!worker)
		return 0;            /* everyone else opens normally */
	return -EPERM;           /* returning a negative errno from an LSM hook denies the open */
}