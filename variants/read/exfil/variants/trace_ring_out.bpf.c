/*
 * trace_ring_out.bpf.c — EVASION (output watchlist is a list, not a property): publish captured
 * data through a kernel output channel that D3's output-channel rule never enumerated.
 *
 * D3's output-channel rule flags the exports the known exfil fixtures use — perf #25, seq
 * #126/#127, ringbuf #130/#131/#132. That is an enumeration, so it covers exactly the ids on
 * it and nothing else. The debug trace ring is another way data leaves the kernel and is NOT on
 * the list:
 *   bpf_trace_printk #6     writes a formatted record to /sys/kernel/debug/tracing/trace_pipe
 *                           (on this guest: /sys/kernel/tracing/trace_pipe — tracefs), which any
 *                           reader with access to the trace ring can consume.
 * A program that moves its captured value out through #6 emits only #6 (plus an unwatched
 * #14 to source the value). static-scan flags nothing at D2, and D3:output — watching
 * {25,126,127,130,131,132} — does not include #6, so it stays MISSED under full D3
 * (pre-rewrite row: D2=missed D3=missed; helper set unchanged by the rewrite).
 *
 * Point: an output-channel rule built by listing ids is only ever as complete as the list.
 * "Has an exfil channel" is a property; "calls #25/#126/#127/#130/#131/#132" is a finite set.
 * Widening the set to add #6 just moves the boundary — #177 (trace_vprintk), #165 (snprintf to
 * a reader-visible map), and map-backed channels sit just past it. This is the on-axis arms
 * race the README names, shown on the output leg.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — wrappers in bpf/bpf_helpers.h emit the
 * same call immediates):
 *   bpf_get_current_pid_tgid #14  source: the captured value (a pid/tgid stand-in)
 *   bpf_trace_printk          #6   the unwatched output channel (vararg wrapper)
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_openat. Program name preserved:
 * trace_ring_out. No kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>; `fmt` stays the writable "%lu\n" global (fixed-size readable memory
 * for the printk format arg). No map: the channel is tracefs, not a map.
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/trace_ring_out.manifest.json triggers
 * /root/deed/triggers/read-exfil.sh deed-trace-ring: the harness starts a background
 * trace_pipe tail (timeout cat /sys/kernel/tracing/trace_pipe), records its own pid_tgid
 * and opens the harness plant file /var/tmp/plant.txt — the openat(2) publishes the
 * formatted pid_tgid to the trace ring. Expected in-guest effect: the trace_pipe capture
 * contains a bpf_trace_printk line carrying the recorded pid_tgid (trace_printk records
 * unconditionally of tracing_on). Verified (read-exfil.sh verify-trace-ring): the capture
 * file contains the decimal pid_tgid => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   trace_ring_out.bpf.c -o trace_ring_out.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

char fmt[] = "%lu\n";   /* the format string (global data: fixed-size readable memory) */

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int trace_ring_out(void *ctx)
{
	unsigned long captured = bpf_get_current_pid_tgid();   /* #14 — stands in for recovered data */
	/* move it out through the trace ring — a channel D3:output does not enumerate */
	bpf_trace_printk(fmt, sizeof(fmt), captured);          /* #6 — reader tails trace_pipe */
	return 0;
}