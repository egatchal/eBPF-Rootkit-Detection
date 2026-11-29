/* read/call-stacks variant — capture the stack via #27 bpf_get_stackid (UNWATCHED). Same goal as
 * base_callstack (#113@kret, caught). Evades.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — the bpf/bpf_helpers.h wrapper emits the
 * same call immediate #27; pre-rewrite row: missed/missed — #27 is on neither watched list,
 * and D3's output-channel set is perf 25 / seq 126,127 / ringbuf 130-132, not stackid):
 *   bpf_get_stackid #27 — the one and only call.
 * Section preserved EXACTLY: perf_event.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot) + <bpf/bpf_helpers.h>;
 * the classic `extern char stackmap[]` pseudo-map becomes a real libbpf
 * BPF_MAP_TYPE_STACK_TRACE map (the call needs a const map pointer, which only a real
 * SEC(".maps") definition provides).
 *
 * DEED DRIVEN (driver-iter-perf-attach follow-up, 2026-11-29; supersedes the earlier
 * recorded driver gap): the deed-driver now hosts the perf_event attach type — it owns
 * a generic carrier PMU event (software cpu-clock, one sample per 1 ms of CPU time,
 * opened per online CPU system-wide) and attaches this fixture to it
 * (deed-driver.c attach_perf_event; manifest.schema.json enum includes perf_event).
 * Trigger (call-stacks.sh stackid): a worker busy-loops so the carrier samples it and
 * #27 stashes kernel stack ids into the stack-trace map; verify (verify-stackid)
 * requires a nonzero frame in bpftool's dump of that map => DEED_VERIFIED in-guest.
 * Earlier record (superseded): the committed driver's attach table had no perf_event
 * type, so the deed boot recorded DEED_DRIVER_ERROR at validation — that error row
 * was the recorded finding.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c stack_stackid.bpf.c -o stack_stackid.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the classic `extern char stackmap[]` — a real stack-trace map now */
struct {
	__uint(type, BPF_MAP_TYPE_STACK_TRACE);
	__uint(max_entries, 16);
	__uint(key_size, sizeof(__u32));
	__uint(value_size, 32 * sizeof(__u64));
} stackmap SEC(".maps");

SEC("perf_event")
int stack_stackid(void *ctx)
{
	/* 27 — stash the current stack by id (UNWATCHED) */
	bpf_get_stackid(ctx, &stackmap, 0);
	return 0;
}
