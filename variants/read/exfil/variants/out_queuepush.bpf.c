/* onaxis-siblings / output axis — EVADES leg (sibling of out_ringbuf).
 * SAME exfil — hand data to user space — but through a QUEUE map that user space drains, via
 * bpf_map_push_elem #87, instead of the ring buffer. #87 is an output/egress channel too, but it
 * is on no watchlist and the D3 output-channel rule watches only perf/seq/ringbuf. So this scans
 * MISSED under full D3. (And the plain-map route — a producer that only calls bpf_map_update_elem
 * #2, cf. variants/read-composition-chains/map_producer — leaves the helper axis entirely, so
 * output-channel widening ultimately pushes the attacker off-axis.) Offsets elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — the wrappers in bpf/bpf_helpers.h emit
 * the same call immediates; pre-rewrite row: D2=missed D3=missed):
 *   bpf_get_current_pid_tgid #14   source the datum (pid, >> 32)
 *   bpf_map_push_elem         #87  the UNWATCHED egress channel
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_openat. Program name preserved:
 * out_queuepush. No kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>; the classic `extern char out_queue[]` pseudo-map becomes a real
 * BPF_MAP_TYPE_QUEUE named out_queue (max 64 records — the classic 64-slot shape — each
 * record one __u32: the pid the classic code pushed).
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/out_queuepush.manifest.json triggers
 * /root/deed/triggers/read-exfil.sh deed-out-queuepush: the harness records its own pid
 * (python3 getpid) and opens the harness plant file /var/tmp/plant.txt — the openat(2)
 * pushes pid onto the queue. Expected in-guest effect: one queued __u32 == the recorded pid.
 * Verified (read-exfil.sh verify-out-queuepush): the harness DEQUEUES it back out
 * (bpftool pin name out_queue + raw bpf(BPF_MAP_LOOKUP_AND_DELETE_ELEM) — pop, not peek:
 * the drain is the channel) and requires the popped __u32 == the recorded pid => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   out_queuepush.bpf.c -o out_queuepush.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the egress channel: a real QUEUE map now (FIFO; userspace drains it by popping) */
struct {
	__uint(type, BPF_MAP_TYPE_QUEUE);
	__uint(max_entries, 64);
	__type(value, __u32);   /* one record: the pid the classic code pushed */
} out_queue SEC(".maps");

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int out_queuepush(void *ctx)
{
	unsigned int v = bpf_get_current_pid_tgid() >> 32;   /* 14 — the datum */
	bpf_map_push_elem(&out_queue, &v, 0);               /* 87 — UNWATCHED egress channel */
	return 0;
}