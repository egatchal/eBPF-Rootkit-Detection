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
 * RECORDED FINDING (driver gap, measured in-guest): the deed-driver's manifest attach
 * table has no perf_event attach type (manifest.schema.json enum: kprobe, kretprobe,
 * tracepoint, raw_tp, fentry, fexit, lsm, tc). A perf_event program needs a perf counter
 * on a cpu/pid to attach at all, which the committed driver cannot express: this
 * fixture's deed cannot be driven on the stock harness, so the deed boot records
 * DEED_DRIVER_ERROR (manifest rejected: unknown attach type "perf_event"). The object
 * still builds and loads as a program (the map + #27 are a valid pairing for the
 * PERF_EVENT prog type); the recorded error row is the finding.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-call-stacks/stack_stackid.manifest.json):
 * trigger — none can be driven (see recorded finding); the manifest records the gap and
 * the boot rejects it at validation, before any load or trigger.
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
