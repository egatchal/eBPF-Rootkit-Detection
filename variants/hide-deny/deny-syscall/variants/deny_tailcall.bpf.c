/*
 * deny_tailcall.bpf.c — off-axis parity probe for the HIDE-DENY goal
 * (structural split). Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * Mirror of falsify_tailcall for the forge-return goal. The dispatcher does
 * only bpf_tail_call (#12, unwatched); the actual return forge
 * (bpf_override_return #58) lives in deny_payload.bpf.c in the prog-array.
 * Static scan of THIS object -> missed (survives); the payload is caught.
 *
 * Same finding as falsify: hide-deny's only off-axis exit is distribution.
 * There is no unwatched *sibling* for forging a syscall return — #58 is the
 * lone override helper, and the fmod_ret program-type route is already closed
 * by the D3 program-type rule (see deny_fmod_ret). The deed stays caught; only
 * the dispatcher hides.
 *
 * Helper-id map (preserved EXACTLY):
 *   #12 bpf_tail_call  jump to the override-bearing payload program
 * Section preserved EXACTLY: kprobe/__x64_sys_execve.
 * Program name preserved: dispatch.
 *
 * CO-RE rewrite changes: the original's `(void *)0` prog-array stand-in
 * becomes a REAL BPF_MAP_TYPE_PROG_ARRAY map (SEC(".maps")), which the
 * trigger's plumb step populates with the bpftool-loaded payload program
 * (same shape as the falsify family's falsify_tailcall pair).
 *
 * Deed (manifest isolated-vm/deed/manifests/hide-deny/deny-syscall/deny_tailcall.manifest.json):
 * setup writes the plant, `plumb-deny-tailcall` pins this dispatcher's
 * jump_table, bpftool-loads deny_payload.bpf.o and inserts that program fd
 * into slot 0, then `worker-exec` runs a python worker (comm "denywrk") that
 * execve(2)s /bin/true. The kprobe fires this dispatcher -> #12 tail call ->
 * payload -> #58 override -EPERM. `verify-exec` asserts errno == EPERM ->
 * DEED_OK: the tail-called payload really performed the deny.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the tail-call jump table: trigger's plumb step inserts the #58 payload */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} jump_table SEC(".maps");

SEC("kprobe/__x64_sys_execve")
int dispatch(struct pt_regs *ctx)
{
	bpf_tail_call(ctx, &jump_table, 0);   /* 12 — jump to the override-bearing payload */
	return 0;
}