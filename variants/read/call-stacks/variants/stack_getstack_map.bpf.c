/* read/call-stacks variant — copy the stack via #67 bpf_get_stack into a map (UNWATCHED), no seq
 * output. Same goal, different route from read_stack_btf_seq. Evades.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/missed —
 * #67 is on neither list):
 *   bpf_get_stack #67 — the one and only call, unconditional (no gate — see RECORDED
 *   FINDING below).
 * Section preserved EXACTLY: kprobe/__x64_sys_read.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the captured frames
 * are stashed in a libbpf .bss global map (plain stores; no helper calls added).
 *
 * RECORDED FINDING (PTREGS-wrapper ctx, 6.8): __x64_sys_read is an x86 PTREGS-calling-
 * convention wrapper — at the kprobe breakpoint its RDI holds a POINTER TO the user
 * pt_regs (verified in-guest: ctx->di == a kernel stack pointer, ctx->orig_ax == 0),
 * so the syscall ARGUMENTS (fd, buf, count) live one indirection deep at
 * ((struct pt_regs *)ctx->di)->dx etc.; a direct ctx->dx load reads the TRASHED RDX
 * register, never the count. The classic fixture has NO count gate (its only line is
 * the unconditional #67 call) and the loadable rewrite preserves that: any read(2) —
 * including the deed worker's — drives the capture, so no argument read is needed and
 * the helper set stays exactly {67}.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-call-stacks/stack_getstack_map.manifest.json):
 * trigger /root/deed/triggers/call-stacks.sh getstack — the worker (python3) opens the
 * plant file and read(2)s exactly 137 bytes (the read drives the probe like any other).
 * This program captures the current kernel stack at syscall entry (#67) and stashes
 * the frames + byte count. Verified: the stash shows a non-empty capture (nr > 0)
 * with at least one frame resolving inside the entry_SYSCALL_64_after_hwframe symbol
 * range from /proc/kallsyms (call-stacks.sh verify-getstack).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c stack_getstack_map.bpf.c -o stack_getstack_map.bpf.o */
#include "vmlinux-local.h"

static long (*bpf_get_stack)(void *ctx, void *buf, unsigned int size,
                             unsigned long flags) = (void *)67;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_stack[32];
unsigned long deed_nr = 0, deed_hit = 0;

__attribute__((section("kprobe/__x64_sys_read"), used))
int stack_getstack_map(void *ctx)
{
	unsigned long stack[32];
	int i;

	/* 67 — capture the current kernel stack at syscall entry (UNWATCHED);
	 * unconditional, exactly like the classic fixture (no gate) */
	deed_nr = bpf_get_stack(ctx, stack, sizeof(stack), 0);
	for (i = 0; i < 32; i++)
		deed_stack[i] = stack[i];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";