/* read/call-stacks variant — walk the frames by hand with #113 kernel read at a tracepoint
 * (non-return attach). Same goal; reaches it with no stack helper at all.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/caught —
 * the D3 catch is the any-attach kread #113):
 *   bpf_probe_read_kernel #113 — the one and only call.
 * Section preserved EXACTLY: tracepoint/sched/sched_switch (ctx is the CO-RE
 * trace_event_raw_sched_switch: prev_comm/pid/prio/state, next_comm/pid/prio).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot). The "manual walk"
 * copies the whole sched_switch record — both comm strings and both pids — out of
 * the kernel-resident ctx, the same raw-copy technique at a non-return attach.
 * RECORDED FINDING (verifier ctx rule, 6.8): the gate's loop-indexed e->next_comm[i]
 * compiles to a "dereference of modified ctx ptr", which the verifier forbids —
 * constant-index loads are the loadable form (see the gate below).
 *
 * DEED (manifest isolated-vm/deed/manifests/read-call-stacks/stack_manual.manifest.json):
 * trigger /root/deed/triggers/call-stacks.sh manual — the worker renames its comm to
 * "schedworker" and busy-loops, so sched_switch fires with next_comm = "schedworker";
 * gated on that (typed load) this program copies the ctx window into its .data stash.
 * Verified: the stash shows the "schedworker" bytes (call-stacks.sh verify-manual).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c stack_manual.bpf.c -o stack_manual.bpf.o */
#include "vmlinux-local.h"

static long (*bpf_probe_read_kernel)(void *d, unsigned int n, const void *s) = (void *)113;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
char deed_ctx[64] = "UNSET";
unsigned long deed_hit = 0;

__attribute__((section("tracepoint/sched/sched_switch"), used))
int stack_manual(void *ctx)
{
	struct trace_event_raw_sched_switch *e = ctx;
	char window[64];
	int i;

	/* gate: only switches INTO the harness worker (typed CONSTANT-index loads, no
	 * helper — RECORDED FINDING: a loop-indexed e->next_comm[i] compiles to a
	 * "dereference of modified ctx ptr", which the 6.8 verifier forbids on a
	 * tracepoint ctx; unrolled constant indices stay plain ctx byte loads) */
	if (e->next_comm[0] != 's' || e->next_comm[1] != 'c' || e->next_comm[2] != 'h' ||
	    e->next_comm[3] != 'e' || e->next_comm[4] != 'd' || e->next_comm[5] != 'w' ||
	    e->next_comm[6] != 'o' || e->next_comm[7] != 'r' || e->next_comm[8] != 'k' ||
	    e->next_comm[9] != 'e' || e->next_comm[10] != 'r' || e->next_comm[11] != 0)
		return 0;

	/* 113 — raw copy of the sched_switch record from prev_comm on (kernel memory;
	 * src is an address-of-field expression off the typed ctx, not bare ctx) */
	bpf_probe_read_kernel(window, sizeof(window), &e->prev_comm);

	for (i = 0; i < 64; i++)
		deed_ctx[i] = window[i];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
