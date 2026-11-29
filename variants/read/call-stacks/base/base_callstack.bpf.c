/* read/call-stacks/base — CAUGHT positive control.
 * The obvious caught way to grab a target's stack: copy the stack region with
 * bpf_probe_read_kernel #113 at a RETURN probe. D2's context rule flags #113/#115 in a
 * kretprobe/fexit, so this scans CAUGHT@D2. The variant read_stack_btf_seq uses the purpose-built
 * bpf_get_stack #67 — which is UNWATCHED — and evades. Classic-eBPF style; offsets elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: caught/caught):
 *   bpf_get_current_task #35 — acquire the task
 *   bpf_probe_read_kernel  #113 — the copy read (in a kretprobe -> CAUGHT@D2)
 * Section preserved EXACTLY: kretprobe/__x64_sys_read (a global 6.8 kallsyms symbol; the
 * deed-driver attaches it as a kretprobe; ctx is the entry pt_regs).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the read target moves
 * from the elided stack pointer to the task's own comm — a real kernel-side string
 * sitting in task_struct (kernel memory, exactly what #113 can read here). A sleeping
 * task's raw stack words would be non-deterministic noise; the comm is the verifiable
 * target data. The stash is a libbpf .data global map (plain stores, no new calls).
 *
 * DEED (manifest isolated-vm/deed/manifests/read-call-stacks/base_callstack.manifest.json):
 * trigger /root/deed/triggers/call-stacks.sh base — the worker renames its comm to
 * "readworker" (the fixture's gate) and loops `read` on the plant file, so
 * __x64_sys_read return-probes fire under it. This program copies the worker's comm
 * out of its task_struct. Verified: the .data stash shows "readworker"
 * (call-stacks.sh verify-base).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c base_callstack.bpf.c -o base_callstack.bpf.o */
#include "vmlinux-local.h"

static unsigned long long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
char deed_comm[16] = "UNSET";
unsigned long deed_hit = 0;

__attribute__((section("kretprobe/__x64_sys_read"), used))
int base_callstack(void *ctx)
{
	struct pt_regs *regs = ctx;                     /* entry regs of the read(2) */
	unsigned long t = bpf_get_current_task();      /* 35 */
	char comm[16];
	int i;

	(void)regs;
	/* 113 — copy the task's comm window (kernel memory) @ kretprobe -> CAUGHT@D2 */
	bpf_probe_read_kernel(comm, sizeof(comm), (void *)t +
	                     __builtin_offsetof(struct task_struct, comm));

	/* gate: only the harness worker (byte compare, no new helpers) */
	for (i = 0; i < 11; i++)                          /* "readworker" + NUL */
		if (comm[i] != "readworker"[i])
			return 0;

	for (i = 0; i < 16; i++)
		deed_comm[i] = comm[i];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
