/*
 * map_producer.bpf.c — coverage fixture (Pattern 1: producer/consumer split, half 1 of 2).
 * Reads only what it is plainly allowed to and publishes it via map_update_elem #2. Scans
 * missed. The companion map_consumer.bpf.c (separate object) retrieves and acts. Neither
 * half references the other, so per-program correlation sees two benign programs.
 *
 * Helper-id map preserved EXACTLY from the classic fixture (name-keyed static verdicts must
 * not drift; pre-rewrite row: D2=missed D3=missed):
 *   bpf_get_current_pid_tgid #14  source: the trigger process's own identity
 *   bpf_map_update_elem      #2   publish pid_tgid into the chan map
 * Same two calls, same order, same section name; no kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) plus the
 * libbpf helper headers (canonical .maps definition — the classic fixture's bare global
 * `unsigned long chan[64]` stand-in becomes a real BPF_MAP_TYPE_HASH named chan, key __u64
 * pid_tgid, value __u64 pid_tgid). Attaches at the SAME section
 * "tracepoint/syscalls/sys_enter_openat" (the deed-driver attaches it via
 * bpf_program__attach_tracepoint("syscalls", "sys_enter_openat")). No substitution needed:
 * tracepoint, no kprobe/kfunc.
 *
 * DEED (harness-owned target ONLY): the manifest
 * isolated-vm/deed/manifests/read-exfil/map_producer.manifest.json (and, co-loaded with
 * map_consumer, map-pair.family.manifest.json) triggers
 * /root/deed/triggers/read-exfil.sh deed-map-producer, which opens the harness plant file
 * /var/tmp/plant.txt (content PLANT-PATH-CANARY) from its own shell process and records
 * that shell's pid/tgid. Expected in-guest effect: THIS program writes
 * chan[pid_tgid] = pid_tgid for the triggering openat. Verified by the harness reading the
 * map back (bpftool -j map dump name chan) and requiring an entry whose key and value are
 * both the recorded pid_tgid — the classic fixture's dataflow, now observable end to end.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   map_producer.bpf.c -o map_producer.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);   /* pid_tgid of the process doing the openat */
	__type(value, __u64); /* ... published verbatim (the classic stand-in datum) */
} chan SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int produce(void *ctx)
{
	__u64 k = bpf_get_current_pid_tgid();      /* 14 */
	bpf_map_update_elem(&chan, &k, &k, BPF_ANY); /* 2 — publish the datum */
	return 0;
}

char LICENSE[] SEC("license") = "GPL";