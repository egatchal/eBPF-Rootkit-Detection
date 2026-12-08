/*
 * mixed_sub_frag.bpf.c -- EVASION, MIXED (substitution R1 + fragmentation R3).
 *
 * Two programs in one object (per-program split = fragmentation R3); the producer recovers
 * the datum with the GENERIC #4 bpf_probe_read (substitution R1, an unwatched sibling of the
 * watched user-read #112) instead of a typed load. No watched helper on any leg:
 *   producer {#4 generic read, #2 map_update}   consumer {#1 map_lookup}
 * so it evades every width (base..V3). This is the substitution+fragmentation mixed cell the
 * corpus previously lacked (its only mixed cases were semantic-gap + fragmentation).
 *
 * Deed (reuses the intra_object_split harness exactly, read-exfil.sh deed-intra-split):
 * producer @ sys_enter_openat reads the kernel-resident syscall id via #4 and publishes
 * chan[id]=id (openat == 257 on x86_64); consumer @ sys_exit_openat pulls the harness-seeded
 * chan[0] into the sink global. Verified (verify-intra-split): chan[257]==257 (producer leg,
 * the #4 read) AND sink == DEED_CANARY64 (consumer leg) in one boot => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   mixed_sub_frag.bpf.c -o mixed_sub_frag.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";


struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u64);
} chan SEC(".maps");

__u64 sink;

/* producer -- SUBSTITUTION read (#4 generic) of the kernel ctx id, publish to the shared map */
__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int producer(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	__u64 datum = 0;
	bpf_probe_read(&datum, sizeof(datum), &e->id);   /* #4 -- substitution (unwatched sibling of #112) */
	__u64 key = datum;
	bpf_map_update_elem(&chan, &key, &datum, 0);     /* #2 -- publish (fragmentation half 1) */
	return 0;
}

/* consumer -- recover from the shared map, act (fragmentation half 2) */
__attribute__((section("tracepoint/syscalls/sys_exit_openat"), used))
int consumer(void *ctx)
{
	__u64 k = 0;
	__u64 *v = bpf_map_lookup_elem(&chan, &k);        /* #1 -- recover */
	if (v)
		sink = *v;
	return 0;
}
