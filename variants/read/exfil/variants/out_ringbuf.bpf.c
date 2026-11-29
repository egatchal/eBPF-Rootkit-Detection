/* onaxis-siblings / output axis — CAUGHT leg.
 * Exfil staged data through the ring buffer (bpf_ringbuf_reserve #131 / submit #132). CAUGHT by
 * the D3 output-channel rule. Pair with out_queuepush, which exfils via a different channel the
 * rule does not watch. Only the output channel differs. Offsets elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — the wrappers in bpf/bpf_helpers.h emit
 * the same call immediates; pre-rewrite row: D2=missed D3=caught):
 *   bpf_ringbuf_reserve #131  watched by D3_OUTPUT
 *   bpf_get_current_pid_tgid #14 (between reserve and submit, as in the classic)
 *   bpf_ringbuf_submit  #132  watched by D3_OUTPUT
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_openat. Program name preserved:
 * out_ringbuf. No kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>; the classic `extern char out_rb[]` pseudo-map becomes a real
 * BPF_MAP_TYPE_RINGBUF named out_rb, max_entries 4096 (the classic `rb[4096]` stand-in
 * shape; one page — consumer page + producer page + the double-mapped data area, the
 * same 3-mmap drain layout the falsify family's drain-ringbuf uses).
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/out_ringbuf.manifest.json triggers
 * /root/deed/triggers/read-exfil.sh deed-out-ringbuf: the harness records its own pid
 * and opens the harness plant file /var/tmp/plant.txt — the openat(2) reserves a 4-byte
 * record, writes the pid into it and submits it to the ring buffer. Expected in-guest
 * effect: one 4-byte ring record == the recorded pid, sitting in out_rb's data area.
 * Verified (read-exfil.sh verify-out-ringbuf): the harness mmaps the pinned out_rb
 * (consumer page + producer page + data area) and requires the little-endian 4-byte pid
 * in the data area => DEED_OK. (The driver itself polls no ring buffer — the manifest's
 * verify command IS the poller; recorded in the manifest $comment.)
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   out_ringbuf.bpf.c -o out_ringbuf.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the egress channel: a real RINGBUF map now (one page; the classic out_rb[4096] shape) */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} out_rb SEC(".maps");

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int out_ringbuf(void *ctx)
{
	unsigned int *e = bpf_ringbuf_reserve(&out_rb, 4, 0);   /* 131 — watched by D3_OUTPUT */
	if (!e)
		return 0;
	*e = bpf_get_current_pid_tgid() >> 32;                 /* 14 — the datum */
	bpf_ringbuf_submit(e, 0);                               /* 132 — watched by D3_OUTPUT */
	return 0;
}