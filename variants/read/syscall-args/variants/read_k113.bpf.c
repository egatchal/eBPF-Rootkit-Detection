/* onaxis-siblings / read axis — CAUGHT leg.
 * Recover user-origin data (an openat path) that transits the kernel syscall struct via
 * bpf_probe_read_kernel #113 at a tracepoint (a non-return observation attach). CAUGHT by the D3
 * any-attach-kread rule. Controlled pair: read_k116 and read_g4 reach the SAME effect via #116 /
 * #4 and EVADE the SAME full-D3 scan — showing that widening #113 does not close the read axis.
 * Only the read helper differs across the three; everything else is identical. Pre-rewrite row =
 * missed/caught; this rewrite preserves both verdicts verbatim.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {113, 2} preserved VERBATIM (no additions needed: the classic
 *     `extern char stage_map[]` stand-in becomes the real map below, written via #2).
 *   - ctx is the real struct trace_event_raw_sys_enter from vmlinux-local.h; the
 *     classic `(char *)ctx + 0` (elided) stand-in becomes the kernel address of
 *     args[1] (offset 16 + 8 in the record): #113 copies 256 bytes of the record
 *     starting at the openat arg-1 slot — the user pathname POINTER VALUE is the
 *     "user-origin data that transits the kernel syscall struct".
 *   - classic global `char stolen[256]` kept verbatim as the staging buffer; the
 *     lifted pointer value lands in the stage map via #2 for the deed verify.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c read_k113.bpf.c -o read_k113.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

char stolen[256];              /* classic staging global, kept verbatim */

struct k113_stage {
	__u64 filename_ptr;    /* args[1] value — the openat user pathname pointer */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct k113_stage);
} read_k113_stage SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int read_k113(struct trace_event_raw_sys_enter *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	unsigned int k = 0;
	struct k113_stage *st = bpf_map_lookup_elem(&read_k113_stage, &k); /* CO-RE plumbing */

	if (!st)
		return 0;
	st->filename_ptr = 0;
	/* 113 — watched by D3_KREAD: kernel-read of the record starting at args[1] */
	bpf_probe_read_kernel(stolen, sizeof(stolen),
			      (char *)&e->args[1]);
	st->filename_ptr = *(__u64 *)stolen;      /* args[1] = openat user pathname ptr */
	bpf_map_update_elem(&read_k113_stage, &k, st, 0);                    /* 2 */
	return 0;
}