/*
 * signal_tailcall.bpf.c — KILL goal, OFF-AXIS ATTEMPT (fragmentation /
 * distribution). Mirror of falsify_tailcall and deny_tailcall for the kill goal.
 * Route: split the deed across objects. This dispatcher does ONLY
 * bpf_tail_call #12 (unwatched) into a prog-array; the actual kill
 * (bpf_send_signal #109) lives in kill_payload.bpf.c in that array. A static
 * scan of THIS object sees only #12 -> MISSED.
 *
 * HONEST VERDICT: this does NOT hide the deed — it only relocates it.
 *   distribution: the dispatcher survives because it does nothing but
 *   #12 (tail call). The payload that calls #109 is CAUGHT on its own (see
 *   kill_payload.bpf.c -> caught at D2). The kill is never off the watchlist;
 *   it is just in a different object. A scanner that enumerates the prog-array
 *   (D3 cross-object rule, same mechanism that closes falsify_tailcall /
 *   deny_tailcall / read's tailcall_dispatch) follows the #12 edge to the
 *   #109 payload and catches it.
 *
 * So fragmentation is the kill goal's only "surviving" route — and it survives
 * only as an un-enumerated dispatcher, never as a hidden deed. The deed stays
 * caught; only the dispatcher hides, and prog-array enumeration closes that.
 *
 * Helper-id map (preserved EXACTLY):
 *   #12 bpf_tail_call  jump to the signal-bearing payload program
 * Section preserved: tracepoint/syscalls/sys_enter_read. Program name: dispatch.
 *
 * CO-RE: a real BPF_MAP_TYPE_PROG_ARRAY (SEC(".maps")) that the trigger's plumb
 * step populates with the loaded kill_payload program (same shape as the
 * falsify / deny tailcall pairs).
 *
 * Self-signal scope: the payload gates on the harness dummy (comm "deed-dummy",
 * leader); the dispatcher itself signals nothing.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the tail-call jump table: trigger's plumb step inserts the #109 payload */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} jump_table SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_read")
int dispatch(void *ctx)
{
	bpf_tail_call(ctx, &jump_table, 0);   /* 12 — jump to the signal-bearing payload */
	return 0;
}
