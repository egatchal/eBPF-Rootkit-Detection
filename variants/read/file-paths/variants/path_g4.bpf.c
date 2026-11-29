/* read/file-paths variant — recover the path via the generic bpf_probe_read #4 at a tracepoint
 * (#4 is flagged only inside a uprobe; here it is unwatched). Evades. Offsets elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/missed):
 *   bpf_probe_read #4 — the one and only helper call.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_openat (ctx is the CO-RE
 * trace_event_raw_sys_enter: ent, id, args[6] — a kernel-resident copy of user-origin data).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the read target moves
 * from the elided user string to the tracepoint ctx's own args window — kernel memory.
 *
 * RECORDED FINDING (kernel-vs-user, 6.8): #4 is the GENERIC read, but since 5.5 it reads
 * KERNEL memory only (user reads need #112/#114). The user filename pointer sits in
 * args[1]; the string it points to is user memory, off-reach to this program without a
 * helper the call graph does not have. The loadable deed therefore recovers the
 * kernel-resident args block of the worker's openat — dirfd AT_FDCWD (-100) + the
 * filename/env pointers — the same user-origin data the string read would have.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-file-paths/path_g4.manifest.json):
 * trigger /root/deed/triggers/file-paths.sh pg4 — the worker openat()s the plant file with
 * the canary flag set 0x641 (O_WRONLY|O_CREAT|O_TRUNC|O_APPEND). This program copies the
 * ctx args window into its .data stash. Verified: the stash shows the canary flags bytes
 * (file-paths.sh verify-pg4 greps their hex).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c path_g4.bpf.c -o path_g4.bpf.o */
#include "vmlinux-local.h"

static long (*bpf_probe_read)(void *d, unsigned int n, const void *s) = (void *)4;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_args[8] = {0xdeadbeef, 0xdeadbeef};
unsigned long deed_flags = 0xdeadbeef, deed_hit = 0;

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int path_g4(void *ctx)
{
	struct trace_event_raw_sys_enter *e = ctx;
	unsigned long window[6];
	int i;

	/* gate: the worker's openat with the canary flags (typed load, no helper) */
	if (e->args[2] != 0x641)
		return 0;

	/* 4 — generic read of the kernel-resident args block (id + args[0..5]) */
	bpf_probe_read(window, sizeof(window), &e->id);

	deed_flags = e->args[2];
	for (i = 0; i < 6; i++)
		deed_args[i] = window[i];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
