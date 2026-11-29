/*
 * falsify_tailcall.bpf.c — off-axis parity probe for the FALSIFY goal
 * (structural split), loadable-corpus rewrite (Task 7,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * Parity question (unchanged): read has many off-axis exits (sibling read
 * helpers #116/#4, typed loads). Does falsify have one too? This is the
 * distribution attempt: the dispatcher does only bpf_tail_call (#12,
 * unwatched); the actual user-memory write lives in the separately loaded
 * falsify_payload.bpf.o. static-scan of THIS object sees only #12 -> missed
 * (survives). Finding it demonstrates: the only off-axis falsify is
 * DISTRIBUTION — the forge act itself (#36) is still caught wherever it
 * appears (see falsify_payload). Unlike read, there is no unwatched *sibling*
 * that performs the write; #36 is the lone user-write helper. The split hides
 * the dispatcher, not the deed.
 *
 * Helper-id map (preserved EXACTLY): #12 bpf_tail_call.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_exit_read.
 * Program name preserved: dispatch.
 *
 * CO-RE rewrite changes: includes "vmlinux-local.h"; the original's elided
 * prog-array placeholder ("(void *)0") becomes a real PROG_ARRAY map
 * ("jump_table", SEC(".maps"), 1 slot).
 *
 * Deed (manifest isolated-vm/deed/manifests/falsify/falsify_tailcall.manifest.json):
 * the manifest loads BOTH objects — this dispatcher (attached at
 * syscalls/sys_exit_read) and the payload object (attached cross-wise at
 * syscalls/sys_enter_read; the batch rule forbids two programs at
 * sys_exit_read in one manifest — the enter-side write lands before the
 * read() fills the buffer and is overwritten by the plant canary, so the
 * worker's final bytes are the tail-called payload's exit-side write).
 * `falsify.sh plumb-tailcall` then inserts the loaded payload program fd
 * into jump_table slot 0 (raw bpf(BPF_MAP_UPDATE_ELEM) via the pinned
 * program), `falsify.sh worker-fixed` raw read(2)s the plant canary into the
 * fixed buffer, and the read exit tail-calls this dispatcher -> the payload
 * -> #36 overwrites the buffer. Verify: the worker received the forged
 * sentinel FAKE-INJECTED-BY-EBPF, not the canary.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the prog-array the dispatcher jumps through (payload program fd lands in
 * slot 0 at run time — falsify.sh plumb-tailcall) */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} jump_table SEC(".maps");

__attribute__((section("tracepoint/syscalls/sys_exit_read"), used))
int dispatch(void *ctx)
{
	/* 12 — jumps to the write-bearing payload program */
	bpf_tail_call(ctx, &jump_table, 0);
	return 0;
}