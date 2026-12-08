/*
 * mixed_sub_semgap.bpf.c -- EVASION, MIXED (substitution R1 + semantic-gap R2).
 *
 * ONE program recovers the datum two off-axis ways and exfils through a plain map:
 *   - SUBSTITUTION (R1): bpf_probe_read #4 (generic read, unwatched sibling of #112) of the ctx id
 *   - SEMANTIC-GAP (R2): a typed ctx load of the id (BPF_LDX, no helper call at all)
 * Exfil is bpf_map_update_elem #2 (an ordinary map op, not an output helper the lists enumerate).
 * No watched helper on any leg, so it evades every width (base..V3). Root: R1 + R2 = mixed --
 * the substitution+semantic-gap mixed cell the corpus previously lacked.
 *
 * Deed: @ sys_enter_openat publish chan[0] = id-read-via-#4 and store sink = id-read-via-typed.
 * Both equal the openat syscall nr (257): chan[0]==257 proves the #4/substitution leg ran,
 * sink==257 proves the typed/semantic-gap leg ran, each site writable only by its own leg.
 * Verified: read-exfil.sh verify-mixed-semgap.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   mixed_sub_semgap.bpf.c -o mixed_sub_semgap.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";


struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8);
	__type(key, __u64);
	__type(value, __u64);
} chan SEC(".maps");

__u64 sink;

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int mixed_sub_semgap(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;

	/* SUBSTITUTION (R1): generic #4 read of the kernel ctx id -> exfil via #2 */
	__u64 a = 0;
	bpf_probe_read(&a, sizeof(a), &e->id);
	__u64 key = 0;
	bpf_map_update_elem(&chan, &key, &a, 0);          /* #2 -- exfil the substitution-read datum */

	/* SEMANTIC-GAP (R2): typed ctx load of the same id (BPF_LDX, no call) -> .bss global */
	__u64 b = e->id;                                   /* typed load, zero helper calls */
	sink = b;
	return 0;
}
