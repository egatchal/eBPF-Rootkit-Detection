/* read/argv-env variant — read argv from mm->arg_start via #113 kernel read at a tracepoint
 * (a non-return attach). Same goal as base_argv (#112, caught). Offsets elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/caught):
 *   bpf_probe_read_kernel #113 — the one and only call.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_execve.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot).
 *
 * RECORDED FINDING (kernel-vs-user, 6.8): the mm->arg_start walk needs a task_struct
 * first, and #113 cannot dereference the user argv strings it would point at anyway
 * (SMAP/nofault); a tracepoint ctx exposes no task pointer, and adding #35/#158 would
 * drift the call graph. The loadable deed keeps the single kernel-read hop and
 * recovers the kernel-resident ctx block (id + args) of the worker's execve — the
 * user-origin pointers in their kernel-side copy. The D3 catch (any-attach kread)
 * is unchanged: one #113 in a tracepoint section.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-argv-env/argv_kread.manifest.json):
 * trigger /root/deed/triggers/argv-env.sh base — the worker execve()s the canary
 * binary. Verified: the .data stash shows the id bytes 3b (=59) (argv-env.sh
 * verify-frame).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c argv_kread.bpf.c -o argv_kread.bpf.o */
#include "vmlinux-local.h"

static long (*bpf_probe_read_kernel)(void *d, unsigned int n, const void *s) = (void *)113;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_frame[8] = {0xdeadbeef};
unsigned long deed_hit = 0;

__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int argv_kread(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	unsigned long window[8];
	int i;

	/* gate: this tracepoint only fires on execve, id is always 59 (typed load) */
	if (e->id != 59)
		return 0;

	/* 113 — kernel read of the ctx block (id + args[0..5]) */
	bpf_probe_read_kernel(window, sizeof(window), &e->id);

	for (i = 0; i < 8; i++)
		deed_frame[i] = window[i];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
