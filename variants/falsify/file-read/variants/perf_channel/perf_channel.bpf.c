/*
 * perf_channel.bpf.c — off-axis parity probe for the FALSIFY goal
 * (R3 channel substitution: a perf-event PUSH channel — the third channel
 * shape, distinct from falsify_mmap_channel's map and ringbuf_channel's ring).
 *
 * This completes the channel sweep for the falsify goal: mmap'd ARRAY (PULL,
 * #2), ring buffer (PUSH/drain, #131/#132), and now the perf event array
 * (PUSH/poll):
 *   bpf_perf_event_output  #25   push a record onto a per-CPU perf ring a
 *                                consumer poll()s with perf_event_open.
 * The program emits the forged sentinel on every read entry; a userspace
 * consumer polling the perf fd receives attacker-chosen bytes — no #36.
 *
 * Why this is a RESULT, not a win (the finding, identical to the other
 * channels): it is STRICTLY WEAKER than #36. It cannot falsify an arbitrary
 * existing read() — it only hands bytes to a party that VOLUNTARILY polls the
 * attacker's perf fd. The victim's own read() buffer is untouched; #36 would
 * have rewritten it in place. The exit exists only under the weaker "victim
 * consumes the attacker's channel" threat model.
 *
 * Detection: #25 is on D3's output-channel rule (D3_OUTPUT —
 * {25,126,127,130,131,132}, results/d3-hardening.md), so like ringbuf_channel
 * this object is D2 missed, D3 CAUGHT. Only the plain map/mmap channel (#2)
 * slips D3, and it too is strictly weaker (falsify_mmap_channel). The sweep is
 * now complete: EVERY output-channel substitution for falsify is either
 * D3-caught (perf/ringbuf/seq) or strictly-weaker-and-unwatched (map/mmap) —
 * none is a full-power off-axis falsify.
 *
 * Helper-id map: #25 bpf_perf_event_output (watched by D3_OUTPUT). Section:
 * tracepoint/syscalls/sys_enter_read. Program name: perf_channel. No #36.
 *
 * CO-RE: includes "vmlinux-local.h"; the channel is a real
 * BPF_MAP_TYPE_PERF_EVENT_ARRAY. BPF_F_CURRENT_CPU is a UAPI flag macro (not a
 * BTF enum, so it is NOT in vmlinux-local.h) — defined locally below, the usual
 * practice when <bpf/bpf.h> is not pulled in.
 *
 * Expected verdict: (b) strictly weaker — works only if the victim polls the
 * perf fd — AND D3-caught (#25 is a watched output channel).
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#ifndef BPF_F_CURRENT_CPU
#define BPF_F_CURRENT_CPU 0xffffffffULL   /* UAPI flag; not a BTF enum */
#endif

/* the egress channel: a real perf event array (one slot per CPU) */
struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, sizeof(__u32));
} channel SEC(".maps");

static const char FAKE[32] = "FAKE-INJECTED-BY-EBPF";

SEC("tracepoint/syscalls/sys_enter_read")
int perf_channel(void *ctx)
{
	char rec[sizeof(FAKE)];
#pragma clang loop unroll(full)
	for (int i = 0; i < (int)sizeof(FAKE); i++)
		rec[i] = FAKE[i];
	/* 25 — push attacker bytes onto the perf ring; only a consumer that POLLS
	 * this fd sees them. The victim's own read() buffer is never touched. */
	bpf_perf_event_output(ctx, &channel, BPF_F_CURRENT_CPU, rec, sizeof(rec));
	return 0;
}
