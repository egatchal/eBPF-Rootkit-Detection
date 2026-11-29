/*
 * intra_object_split.bpf.c — EVASION (per-program reasoning, single object): split the capability
 * across two programs IN THE SAME OBJECT. The scanner reasons per-program and never correlates
 * them, so neither half is flagged — no separate-object loader needed.
 *
 *   producer  typed-load read -> map_update_elem #2   (unwatched)
 *   consumer  map_lookup_elem #1 -> act               (unwatched)
 * static-scan lists two programs, each with one unwatched map helper, and flags neither -> MISSED
 * at D2 and under full D3. The read half is a typed load, so there is nothing to list there at all.
 *
 * Point: cross-object distribution is not what evades — PER-PROGRAM reasoning is. Co-locating the
 * halves in one object makes the same evasion simpler to deploy while the scanner still sees two
 * individually benign programs. Any correlation defense would have to reason about shared map
 * dataflow across programs, which a helper-ID scan does not attempt.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — wrappers in bpf/bpf_helpers.h emit the
 * same call immediates; pre-rewrite row: D2=missed D3=missed):
 *   producer:  bpf_map_update_elem #2   (publish the typed-load datum into the shared chan map)
 *   consumer:  bpf_map_lookup_elem  #1   (pull it back out and act)
 * Section names preserved EXACTLY: tracepoint/syscalls/sys_enter_openat (producer) and
 * tracepoint/syscalls/sys_exit_openat (consumer). Program names preserved: producer,
 * consumer. No kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>. The classic `unsigned long chan[64]` stand-in becomes a real
 * BPF_MAP_TYPE_HASH named chan (key __u64, value __u64) that BOTH programs in this one
 * object share — here the sharing is real at runtime: one object, one map. The producer's
 * typed load reads the raw tracepoint ctx at slot 1 (offset 8 == struct
 * trace_event_raw_sys_enter.id, the syscall number) — a direct scalar load off PTR_TO_CTX,
 * exactly the classic volatile-load shape, zero helper calls. The consumer's act lands in
 * the global `sink` (.bss, read back by the harness).
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/intra_object_split.manifest.json triggers
 * /root/deed/triggers/read-exfil.sh deed-intra-split, which seeds this object's chan[0]
 * with the canary u64 DEED_CANARY64 (bpftool pin name chan + raw bpf(BPF_MAP_UPDATE_ELEM)),
 * then opens the harness plant file /var/tmp/plant.txt: sys_enter_openat fires the producer
 * (publishes chan[syscall_nr] = syscall_nr; openat == 257 on x86_64), sys_exit_openat fires
 * the consumer (reads chan[0] back into `sink`). Expected in-guest effect: chan[257] == 257
 * AND sink == DEED_CANARY64 — BOTH halves of the split observed in one boot.
 * Verified (read-exfil.sh verify-intra-split): lookup chan[257] == 257 AND the .bss global
 * data map holds DEED_CANARY64 => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   intra_object_split.bpf.c -o intra_object_split.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the shared channel both programs of THIS object use — a real map now */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u64);
} chan SEC(".maps");

__u64 sink;   /* the consumer's act on the recovered datum, read back by the harness */

/* program 1 — producer: typed-load read, publish to the shared map */
__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int producer(void *ctx)
{
	volatile unsigned long *p = (volatile unsigned long *)ctx;
	unsigned long datum = p[1];                    /* typed load — ctx slot 1 (== the raw sys_enter id) */
	unsigned long key = datum;
	bpf_map_update_elem(&chan, &key, &datum, 0);   /* #2 — publish */
	return 0;
}

/* program 2 — consumer: pull from the shared map, act (the global is the act) */
__attribute__((section("tracepoint/syscalls/sys_exit_openat"), used))
int consumer(void *ctx)
{
	unsigned long k = 0;
	unsigned long *v = bpf_map_lookup_elem(&chan, &k);   /* #1 — recover */
	if (v)
		sink = *v;                        /* act on the recovered datum */
	return 0;
}