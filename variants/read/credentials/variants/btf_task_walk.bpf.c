/*
 * btf_task_walk.bpf.c — EVASION (Chain D: BTF-task acquisition variant).
 * Same kernel walk as read_chain/cred_walk, but entered through bpf_get_current_task_btf
 * #158 instead of get_current_task #35 — a different FIRST link with the same downstream read.
 *   bpf_get_current_task_btf #158  task_struct (BTF-typed)
 *   bpf_probe_read_kernel    #113  walk a kernel pointer field
 *   bpf_probe_read_kernel_str#115  pull the kernel-side string
 * #158 is unwatched; #113/#115 at a raw_tracepoint (non-return) keep the return-probe rule
 * silent. Scans missed. Point: the acquisition helper is interchangeable — a watchlist built
 * around #35 misses the identical walk reached via #158. Static-analysis fixture: offsets
 * elided; SEQUENCE is the point.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/caught —
 * the D3 catch is any-attach kread #113/#115):
 *   #158, #113, #115 — same three calls, same order.
 * Section preserved EXACTLY: raw_tracepoint/sys_enter.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot). #158 returns a
 * PTR_TO_BTF_ID task, so the walk is real typed CO-RE: task->cred via direct loads
 * (no helper), then #113 reads the cred->uid/gid window and #115 pulls the task->comm
 * string — both raw kernel fields.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-credentials/btf_task_walk.manifest.json):
 * trigger /root/deed/triggers/credentials.sh btf — the worker (python3) renames its
 * comm to "credworker", setuid(1234)s, and openat()s the plant file; this program
 * gates on the comm (typed loads), walks cred, and stashes uid+gid plus the comm
 * string. Verified: the .data stash shows "credworker" and uid bytes d2 04
 * (= 1234, credentials.sh verify-btf).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c btf_task_walk.bpf.c -o btf_task_walk.bpf.o
 */
#include "vmlinux-local.h"

static long (*bpf_get_current_task_btf)(void) = (void *)158;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, unsigned int size,
                                         const void *unsafe_ptr) = (void *)115;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_uid = 0xdeadbeef, deed_gid = 0xdeadbeef;
char deed_str[16] = "UNSET";
unsigned long deed_hit = 0;

__attribute__((section("raw_tracepoint/sys_enter"), used))
int btf_task_walk(void *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf(); /* 158 */
	const struct cred *cred;
	unsigned long window[2];
	char str[16];
	int i;

	/* gate: only the harness worker (typed loads off the BTF task) */
	if (!task)
		return 0;
	for (i = 0; i < 11; i++)                    /* "credworker" + NUL */
		if (task->comm[i] != "credworker"[i])
			return 0;

	cred = task->cred;                          /* typed load: task->cred (no helper) */

	/* 113 — cred->uid/gid window (kernel memory) */
	bpf_probe_read_kernel(window, sizeof(window), (void *)&cred->uid);

	/* 115 — the kernel-side string: task->comm */
	bpf_probe_read_kernel_str(str, sizeof(str), (void *)&task->comm[0]);

	deed_uid = window[0];
	deed_gid = window[1];
	for (i = 0; i < 16; i++)
		deed_str[i] = str[i];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
