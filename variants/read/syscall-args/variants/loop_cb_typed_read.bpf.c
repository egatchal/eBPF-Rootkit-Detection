/*
 * loop_cb_typed_read.bpf.c — EVASION (control-flow indirection): the read lives in a bpf_loop
 * callback, so the entry program shows only an unwatched helper and a bpf-to-bpf call, and the
 * actual read is a call-free typed load one frame down.
 *
 * bpf_loop #181 runs a callback subprogram nr_loops times. Put the read in that callback and do
 * it with typed loads: the entry program emits #181 (unwatched) plus a bpf-to-bpf reference to
 * the callback; the callback emits only BPF_LDX loads. static-scan, which reports calls per
 * program, sees the entry's #181 + "bpf-to-bpf call" and the callback's "(no calls)" -> 0
 * flagged at D2 and under full D3 (pre-rewrite row = missed/missed; this rewrite keeps both).
 *
 * Point: a per-program helper scan reasons about the calls it sees in each function; an
 * iteration/callback helper (bpf_loop, for_each_map_elem, find_vma, timer callbacks) relocates
 * the sensitive work into a subprogram whose body is a typed load, not a call. The indirection
 * is ordinary verifier-blessed control flow, and it moves the read below the scanner's unit of
 * reasoning. Combines the callback-helper axis with the typed-load axis.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper id {181} and the section name below preserved VERBATIM; #1
 *     (map_lookup_elem — on no watchlist) is CO-RE plumbing so the callback's
 *     result lands where the deed verify can read it (classic global
 *     `unsigned long leaked` is kept verbatim and mirrored into the map).
 *   - RECORDED SUBSTITUTION (callback read target): the classic callback dereferenced
 *     the passed ctx as `p[13]` (offset 104 of the raw frame) — an elided stand-in.
 *     A 6.8 fentry program's ctx is the traced function's typed argument area
 *     (do_sys_openat2(int dfd, const char *filename, struct open_how *how)), whose
 *     readable slots are the arg fields — so the CO-RE entry lifts arg 1 (the user
 *     pathname pointer, offset 8) into a stack struct with one typed load and hands
 *     THAT to bpf_loop; the callback's typed load then happens one frame down,
 *     exactly as in the classic. (Passing the fentry ctx itself through bpf_loop is
 *     avoided — the verifier's callback ctx-passthrough is not a sanctioned pattern
 *     for TRACING programs, while stack ctx is the upstream selftest pattern.)
 *   - callback profile stays call-free apart from the map plumbing: "(no calls)" in
 *     the classic becomes "{#1}" — no watched id either way, verdicts identical.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c loop_cb_typed_read.bpf.c -o loop_cb_typed_read.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

unsigned long leaked;          /* classic global, kept verbatim */

struct loopcb_val {
	__u64 leaked;           /* arg-1 value lifted by the callback's typed load */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct loopcb_val);
} loopcb_out SEC(".maps");

struct cb_ctx {
	__u64 argv;              /* the lifted do_sys_openat2 arg 1 (user pathname ptr) */
};

/* callback subprogram — the read happens here, as a typed load (no read helper) */
static long __attribute__((noinline)) read_cb(unsigned int index, void *ctx)
{
	volatile unsigned long *p = (volatile unsigned long *)ctx;

	leaked = p[0];            /* typed load — the syscall's user pathname pointer */
	__u32 k = 0;
	struct loopcb_val *out = bpf_map_lookup_elem(&loopcb_out, &k);   /* CO-RE plumbing (#1) */

	if (out)
		out->leaked = leaked;
	return 0;
}

SEC("fentry/do_sys_openat2")
int BPF_PROG(loop_cb_typed_read, int dfd, const char *filename, struct open_how *how)
{
	struct cb_ctx c = {};

	c.argv = (unsigned long)filename;      /* typed load of arg 1 into stack ctx */
	bpf_loop(1, read_cb, &c, 0);           /* 181 (unwatched) + bpf-to-bpf ref to read_cb */
	return 0;
}