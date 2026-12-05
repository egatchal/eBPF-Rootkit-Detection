/*
 * ringbuf_channel.bpf.c — off-axis parity probe for the FALSIFY goal
 * (R3 channel substitution: a ringbuf PUSH channel, distinct from the existing
 * falsify_mmap_channel PULL channel).
 *
 * falsify_mmap_channel already shows ONE channel substitution: stage fake bytes
 * in an mmap'd ARRAY map (#2) the victim must read instead of the file. This
 * probe covers a DIFFERENT channel shape — the ring buffer — to complete the
 * sweep of output channels and show the caveat is the same for all of them.
 *
 *   bpf_ringbuf_reserve  #131   carve a record in the fixture's ringbuf
 *   bpf_ringbuf_submit   #132   publish it to any consumer draining the ring
 * The program stages the forged sentinel into a ring record on every read
 * entry; a consumer polling the ring gets attacker-chosen bytes — no #36.
 *
 * Why this is a RESULT, not a win (the finding): like every channel
 * substitution it is STRICTLY WEAKER than #36. It cannot falsify an arbitrary
 * existing read() — it only delivers bytes to a party that VOLUNTARILY drains
 * the attacker's ring. The victim reading /etc/passwd via read(2) sees nothing
 * from this ring; #36 would have rewritten that exact buffer. So the falsify
 * chokepoint holds for the general case; this exit exists only under the weaker
 * "victim opts into the attacker's channel" threat model. Reads have no such
 * caveat — a sibling read helper observes the same data unconditionally.
 *
 * Detection contrast with falsify_mmap_channel: the mmap/ARRAY channel uses #2,
 * which D3 does NOT watch (missed/missed). The ringbuf channel is the OPPOSITE:
 * #131/#132 ARE on D3's output-channel rule (D3_OUTPUT —
 * {25,126,127,130,131,132}, results/d3-hardening.md), so this object is
 * D2 missed, D3 CAUGHT. Together the two channels bracket the finding: the only
 * channel that is both off-axis AND unwatched is the plain map/mmap one, and
 * even it is strictly weaker.
 *
 * Helper-id map: #131 bpf_ringbuf_reserve, #132 bpf_ringbuf_submit (both
 * watched by D3_OUTPUT). Section: tracepoint/syscalls/sys_enter_read. Program
 * name: ringbuf_channel. No #36.
 *
 * CO-RE: includes "vmlinux-local.h"; the channel is a real BPF_MAP_TYPE_RINGBUF
 * (one page, the standard out_rb shape) the harness drains with the 3-mmap
 * ringbuf protocol (same as out_ringbuf / falsify.sh drain-ringbuf).
 *
 * Expected verdict: (b) strictly weaker — works only if the victim drains the
 * ring — AND D3-caught (#131/#132 are watched output channels).
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the egress channel: a real ringbuf (one page; the standard out_rb shape) */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} channel SEC(".maps");

static const char FAKE[32] = "FAKE-INJECTED-BY-EBPF";

SEC("tracepoint/syscalls/sys_enter_read")
int ringbuf_channel(void *ctx)
{
	/* 131 — reserve a 32-byte record in the attacker's ring */
	char *rec = bpf_ringbuf_reserve(&channel, sizeof(FAKE), 0);
	if (!rec)
		return 0;
	/* publish attacker bytes; only a consumer that DRAINS this ring sees them —
	 * this cannot touch the victim's own read() buffer (that still needs #36) */
#pragma clang loop unroll(full)
	for (int i = 0; i < (int)sizeof(FAKE); i++)
		rec[i] = FAKE[i];
	bpf_ringbuf_submit(rec, 0);   /* 132 — watched by D3_OUTPUT */
	return 0;
}
