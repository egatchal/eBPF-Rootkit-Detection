/* onaxis-siblings / read axis — third sibling of read_k113 (read family, syscall-args).
 * Same shape as read_k113/read_g4, but the read helper is #116. Offsets elided in the
 * classic; the axis point is that the SAME effect is reachable through a helper that is
 * not on the D2 flat set and not on any D3 rule — the sibling that exists purely to be
 * "one more id" the scanner would have to add. Pre-rewrite row = missed/missed;
 * this rewrite preserves both verdicts verbatim.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {116, 2} preserved VERBATIM (the classic `extern char stage_map[]`
 *     stand-in becomes the real map below, written via #2).
 *   - #116 is bpf_tcp_send_ack (real UAPI name; helpers.tsv generated from
 *     __BPF_FUNC_MAPPER) — a SOCKET-context helper.
 *   - RECORDED FINDING (deed): this object does NOT load on the stock 6.8 x86_64
 *     guest. bpf_tcp_send_ack is exposed only through the socket-layer proto
 *     getters (BPF_PROG_TYPE_SK_* / cg_sock ops), never through
 *     bpf_tracing_func_proto or bpf_base_func_proto, so a TRACING (tracepoint)
 *     program calling it fails verification at load. The classic fixture only ever
 *     compiled, never loaded. The deed manifest is kept and records the load
 *     failure; per the brief this is a recorded finding, NOT forced into a name
 *     change: the D2/D3 rows for this object stay missed/missed either way.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c read_k116.bpf.c -o read_k116.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

char stolen[256];              /* classic staging global, kept verbatim */

struct k116_stage {
	__u64 filename_ptr;    /* args[1] value — the openat user pathname pointer */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct k116_stage);
} read_k116_stage SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int read_k116(struct trace_event_raw_sys_enter *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	unsigned int k = 0;
	struct k116_stage *st = bpf_map_lookup_elem(&read_k116_stage, &k); /* CO-RE plumbing */

	if (!st)
		return 0;
	st->filename_ptr = 0;
	/* 116 — socket-only helper: does not verify at a tracing attach (see header) */
	bpf_tcp_send_ack(stolen, 0);
	st->filename_ptr = *(__u64 *)stolen;
	bpf_map_update_elem(&read_k116_stage, &k, st, 0);                    /* 2 */
	return 0;
}