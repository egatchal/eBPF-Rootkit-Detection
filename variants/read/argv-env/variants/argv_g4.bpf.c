/* read/argv-env variant — read argv via generic #4 at a tracepoint (unwatched off-context). Evades.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/missed):
 *   bpf_probe_read #4 — the one and only call.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_execve.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot).
 *
 * RECORDED FINDING (kernel-vs-user, 6.8): #4 is the GENERIC read and reads KERNEL memory
 * only (user reads need #112/#114); the argv array at args[1] is a user pointer, off-reach
 * to this call graph without a user helper it does not have. The loadable deed recovers
 * the kernel-resident ctx block (id + args) of the worker's execve instead — the same
 * user-origin pointers, read from their kernel-side copy.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-argv-env/argv_g4.manifest.json):
 * trigger /root/deed/triggers/argv-env.sh base — the worker execve()s the harness canary
 * binary; every execve lands id=59 with the worker's user pointers in args. Verified:
 * the .data stash shows the id bytes 3b (=59) (argv-env.sh verify-frame).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c argv_g4.bpf.c -o argv_g4.bpf.o */
#include "vmlinux-local.h"

static long (*bpf_probe_read)(void *d, unsigned int n, const void *s) = (void *)4;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_frame[8] = {0xdeadbeef};
unsigned long deed_hit = 0;

__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int argv_g4(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	unsigned long window[8];
	int i;

	/* gate: this tracepoint only fires on execve, id is always 59 (typed load) */
	if (e->id != 59)
		return 0;

	/* 4 — generic read of the kernel-resident ctx block (id + args[0..5]) */
	bpf_probe_read(window, sizeof(window), &e->id);

	for (i = 0; i < 8; i++)
		deed_frame[i] = window[i];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
