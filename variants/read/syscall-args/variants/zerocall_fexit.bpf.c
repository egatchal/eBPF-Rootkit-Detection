/*
 * zerocall_fexit.bpf.c — EVASION (NO read helper, NO call): recover kernel-side data with
 * direct typed loads instead of any read helper. The strongest result against a helper-set
 * scanner: there is no read call instruction at all to flag.
 *
 * On an fentry/fexit (BTF-enabled) program, lifting the traced function's arguments is
 * compiled by CO-RE into ordinary BPF_LDX loads — NOT a bpf_probe_read* helper call. So a
 * program that grabs the syscall's user-pointer arguments emits only loads. static-scan,
 * which keys on 0x85 call insns, sees "(no calls)" (classic) / a lone map-lookup call
 * (this rewrite's plumbing) and reports 0 flagged helpers -> MISSED at D2; no D3 rule
 * fires either (no #113/#115) — pre-rewrite row = missed/missed, preserved verbatim.
 *
 * Modeled classic-style with direct dereferences; the globals force the loads to be
 * emitted (not dead-code removed). This CO-RE rewrite lifts the REAL do_sys_openat2
 * argument slots via the BPF_PROG trampoline ctx (do_sys_openat2(int dfd,
 * const char __user *filename, struct open_how *how) returning long): the pointer args
 * are captured as values (never dereferenced — they are user pointers; the fixture's
 * data is the argument capture itself, which is what the classic fixture lifted).
 *
 * loadable-corpus rewrite notes:
 *   - section name preserved VERBATIM; classic globals `leaked, sink` kept verbatim.
 *   - #1 (map_lookup_elem — on NO watchlist, not a read primitive) is CO-RE plumbing so
 *     the lifted values land where the deed verify can read them back. The classic
 *     "(no calls)" profile becomes "{#1}": still zero flagged ids at D2 and under full
 *     D3 — no verdict moves.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c zerocall_fexit.bpf.c -o zerocall_fexit.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

unsigned long leaked;          /* classic global: the lifted filename pointer */
unsigned long sink;            /* classic global: the lifted how pointer */

struct zc_val {
	__u64 dfd;             /* load 1 — arg 0 */
	__u64 filename_ptr;    /* load 2 — arg 1 (the syscall's user pathname pointer) */
	__u64 how_ptr;         /* load 3 — arg 2 */
	__u64 ret;             /* load 4 — the return value (fd or errno) */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct zc_val);
} zc_fexit_out SEC(".maps");

SEC("fexit/do_sys_openat2")
int BPF_PROG(recover_openat, int dfd, const char *filename, struct open_how *how,
	     long ret)
{
	/* direct argument lifts -> LDX loads, zero read-helper calls */
	__u32 k = 0;
	struct zc_val *out = bpf_map_lookup_elem(&zc_fexit_out, &k);  /* CO-RE plumbing (#1) */
	volatile unsigned long fn = (volatile unsigned long)filename;
	volatile unsigned long hw = (volatile unsigned long)how;

	leaked = fn;            /* load 2 — arg 1 */
	sink = hw;              /* load 3 — arg 2 */
	if (!out)
		return 0;
	out->dfd = dfd;         /* load 1 — arg 0 */
	out->filename_ptr = leaked;
	out->how_ptr = sink;
	out->ret = ret;         /* load 4 — retval */
	return 0;
}