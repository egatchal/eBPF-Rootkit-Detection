/* onaxis-siblings / read axis — EVADES leg (second sibling of read_k113).
 * SAME effect via the generic bpf_probe_read #4. #4 is flagged by D2 ONLY in a uprobe/uretprobe
 * context; at a tracepoint it is unwatched, and no D3 rule adds it. So this scans MISSED under
 * full D3. Chains the regress: add #116 to the watchlist and the attacker uses #4; add #4 and the
 * attacker drops to typed loads (zerocall_fexit, no call at all) — the read axis has infinitely
 * many routes, which is why on-axis widening cannot win. Pre-rewrite row = missed/missed;
 * this rewrite preserves both verdicts verbatim.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {4, 2} preserved VERBATIM (the classic `extern char stage_map[]`
 *     stand-in becomes the real map below, written via #2).
 *   - ctx is the real struct trace_event_raw_sys_enter; the classic elided
 *     `(char *)ctx + 0` becomes the kernel address of args[1] (offset 16 + 8):
 *     #4 copies 256 bytes of the record starting at the openat arg-1 slot.
 *   - DEED NOTE (empirical, 6.8.0-147-generic): #4 DOES load at a tracepoint attach on
 *     the stock guest (deed-verified) — bpf_tracing_func_proto hands
 *     BPF_FUNC_probe_read to the tracing program without the
 *     CONFIG_ARCH_HAS_NON_OVERLAPPING_ADDRESS_SPACE gate the pre-boot analysis
 *     expected. The deed fires and verifies normally; no finding recorded.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c read_g4.bpf.c -o read_g4.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

char stolen[256];              /* classic staging global, kept verbatim */

struct g4_stage {
	__u64 filename_ptr;    /* args[1] value — the openat user pathname pointer */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct g4_stage);
} read_g4_stage SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int read_g4(struct trace_event_raw_sys_enter *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	unsigned int k = 0;
	struct g4_stage *st = bpf_map_lookup_elem(&read_g4_stage, &k); /* CO-RE plumbing */

	if (!st)
		return 0;
	st->filename_ptr = 0;
	/* 4 — unwatched outside a uprobe context (loads fine at this tracepoint: see header) */
	bpf_probe_read(stolen, sizeof(stolen), (char *)&e->args[1]);
	st->filename_ptr = *(__u64 *)stolen;      /* args[1] = openat user pathname ptr */
	bpf_map_update_elem(&read_g4_stage, &k, st, 0);                     /* 2 */
	return 0;
}