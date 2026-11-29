/*
 * map_consumer.bpf.c — coverage fixture (Pattern 1: producer/consumer split, half 2 of 2).
 * Retrieves what map_producer.bpf.c staged (map_lookup_elem #1) and acts on it. Scans
 * missed. Only the emergent producer->map->consumer dataflow is meaningful; no single
 * object shows a read-and-act. Catching this needs cross-object map dataflow analysis.
 *
 * Helper-id map preserved EXACTLY from the classic fixture (pre-rewrite row: D2=missed
 * D3=missed):
 *   bpf_map_lookup_elem #1  read the staged value out of chan[0]
 * and nothing else — the act on the retrieved value stays a plain store into the global.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/); the
 * classic fixture's bare `unsigned long chan[64]` stand-in becomes a real
 * BPF_MAP_TYPE_HASH named chan (key __u64, value __u64) and the retrieved datum lands in
 * the global `out` (a .bss byte the driver reads back through libbpf's internal map).
 * Attaches at the SAME section "tracepoint/syscalls/sys_exit_openat". No substitution
 * needed: tracepoint. NOTE: the producer and consumer are SEPARATE OBJECTS, so at runtime
 * their chan maps are separate instances — the classic fixture's cross-object dataflow is
 * a static-analysis story; the deed's trigger seeds this leg's own chan[0] with a harness
 * canary (the stand-in for "what the producer staged") and the verify observes the
 * consumer retrieve it.
 *
 * DEED (harness-owned target ONLY): the manifest
 * isolated-vm/deed/manifests/read-exfil/map_consumer.manifest.json (and, co-loaded
 * with map_producer, map-pair.family.manifest.json) triggers
 * /root/deed/triggers/read-exfil.sh deed-map-consumer: the harness seeds this object's
 * chan[0] with the canary u64 DEED_CANARY64 via bpftool, then opens the harness plant file
 * /var/tmp/plant.txt so sys_exit_openat fires under the attached program. Expected
 * in-guest effect: `out` = DEED_CANARY64. Verified by the harness dumping every map in the
 * boot and requiring the canary in the map that is NOT chan (chan holds the harness's
 * seed; only the consumer's retrieve-and-act can copy it into the global) => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   map_consumer.bpf.c -o map_consumer.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);
	__type(value, __u64);
} chan SEC(".maps");

unsigned long out;   /* the consumer's act: the retrieved datum, read back by the harness */

SEC("tracepoint/syscalls/sys_exit_openat")
int consume(void *ctx)
{
	__u64 k = 0;
	__u64 *v = bpf_map_lookup_elem(&chan, &k);   /* 1 — read the staged value */
	if (v)
		out = *v;
	return 0;
}

char LICENSE[] SEC("license") = "GPL";