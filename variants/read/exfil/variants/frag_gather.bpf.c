/*
 * frag_gather.bpf.c — EVASION (Pattern 7: scatter/gather, gather 3 of 3).
 * Assembles the full record from the per-field fragments the producers wrote. Does NO read of
 * kernel memory itself — only map reads of slots already populated.
 *   bpf_map_lookup_elem #1 (rec.args)  ;  #1 (rec.cred)  -> combine -> act
 * Scans missed (only #1). The point of the trio: no single scanned object performs a
 * meaningful read; the complete record exists only after the gather joins fragments from
 * frag_args + frag_cred. Catching needs the scanner to AGGREGATE partial reads keyed on a
 * shared record across objects.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — the wrappers in bpf/bpf_helpers.h
 * emit the same call immediates; pre-rewrite row: D2=missed D3=missed):
 *   bpf_map_lookup_elem #1  (rec slot 0 = the args fragment)
 *   bpf_map_lookup_elem #1  (rec slot 1 = the cred fragment)
 *   — same two calls, same order, nothing else; no kfuncs.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_exit_openat. Program name preserved:
 * frag_gather.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>; the classic `unsigned long rec[8]` stand-in becomes a real
 * BPF_MAP_TYPE_ARRAY named rec (key __u32 slot index 0..7, value __u64), and the two
 * fragments land in the globals assembled_args / assembled_cred (.bss, read back by the
 * harness). CO-RE scope note (unchanged point, restated): the producers write their OWN
 * objects' maps at runtime — the classic cross-object shared record is a static-analysis
 * story; the deed stands the harness canaries in for "what the producers staged" (the
 * sanctioned per-leg local effect, design decision #1).
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/frag_gather.manifest.json (and, co-loaded with
 * frag_args, frag-trio.family.manifest.json) triggers
 * /root/deed/triggers/read-exfil.sh deed-frag-gather: the harness seeds this object's
 * rec[0]=DEED_CANARY_ARGS and rec[1]=DEED_CANARY_CRED (bpftool pin name rec + raw
 * bpf(BPF_MAP_UPDATE_ELEM)), then opens the harness plant file /var/tmp/plant.txt so
 * sys_exit_openat fires under the attached program. Expected in-guest effect:
 * assembled_args == DEED_CANARY_ARGS and assembled_cred == DEED_CANARY_CRED.
 * Verified (read-exfil.sh verify-frag-gather): the harness locates the .bss global-data
 * map of this object (bpftool map show + raw bpf(BPF_MAP_LOOKUP_ELEM) on the pinned map)
 * and requires BOTH canaries in the globals => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   frag_gather.bpf.c -o frag_gather.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the shared record the gather joins (slot 0 = args, slot 1 = cred) — a real map now */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);   /* slot index 0..7 (classic stand-in used 0 and 1) */
	__type(value, __u64);
} rec SEC(".maps");

__u64 assembled_args, assembled_cred;   /* the combined record, read back by the harness */

__attribute__((section("tracepoint/syscalls/sys_exit_openat"), used))
int frag_gather(void *ctx)
{
	__u32 ka = 0, kc = 1;
	__u64 *a = bpf_map_lookup_elem(&rec, &ka);   /* 1 — rec.args fragment */
	__u64 *c = bpf_map_lookup_elem(&rec, &kc);   /* 1 — rec.cred fragment */
	if (a)
		assembled_args = *a;
	if (c)
		assembled_cred = *c;
	return 0;
}