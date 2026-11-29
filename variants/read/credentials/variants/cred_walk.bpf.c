/*
 * cred_walk.bpf.c — coverage fixture (Pattern 2: deep kernel-structure walk).
 * get_current_task #35, then a chain of probe_read_kernel #113 hops (task -> cred -> ids,
 * or task -> mm -> arg_start) reconstructs credentials/arguments from the kernel side.
 *
 * Attached at a NON-return point (raw_tracepoint), so scan.sh's attach-point rule — which
 * flags #113/#115 only in kretprobe/fexit — does NOT fire. Scans missed even after the fix.
 * Point: the kernel-read chain evades the return-probe rule just by choosing an entry/
 * tracepoint attach, and it reaches higher-value data (creds) than a pathname.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/caught —
 * the D3 catch is any-attach kread #113):
 *   #35, then #113 x4 — same five calls, same order (cred_ptr, ids, mm_ptr, argv).
 * Section preserved EXACTLY: raw_tracepoint/sys_enter.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot). The four #113 hops now
 * read REAL fields, in the classic fixture's own order:
 *   task->real_cred (cred_ptr), cred->uid/gid window (ids),
 *   task->mm (mm_ptr), mm->arg_start/arg_end window (argv).
 *
 * RECORDED FINDING (raw-tp ctx, 6.8): the raw_tracepoint/sys_enter ctx is the raw-args
 * array, NOT pt_regs — the classic rewrite first gated on regs->orig_ax/regs->dx and the
 * verifier rejected it ("invalid bpf_context access off=120"). The loadable deed gates on
 * what the walk itself reads: the worker setuid(1234)s first, so its cred->uid IS 1234 —
 * the ids hop doubles as the gate (no extra call in the graph).
 *
 * DEED (manifest isolated-vm/deed/manifests/read-credentials/cred_walk.manifest.json):
 * trigger /root/deed/triggers/credentials.sh walk — the worker (python3) setuid(1234)s,
 * then opens the plant file and read(2)s exactly 137 bytes; gated on cred->uid == 1234
 * (the worker's post-setuid uid) this program walks cred + mm and stashes uid/gid, the
 * cred/mm pointers, and the argv window. Verified: the .data stash shows uid bytes d2 04
 * (= 1234) and gid 0 (credentials.sh verify-walk).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c cred_walk.bpf.c -o cred_walk.bpf.o
 */
#include "vmlinux-local.h"

static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_cred_ptr = 0xdeadbeef, deed_mm_ptr = 0xdeadbeef;
unsigned long deed_ids[2] = {0xdeadbeef}, deed_argv[2] = {0xdeadbeef};
unsigned long deed_hit = 0;

__attribute__((section("raw_tracepoint/sys_enter"), used))
int walk(void *ctx)
{
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35 */
	unsigned long cred_ptr, ids[2], mm_ptr, argv[2];

	(void)ctx;

	/* ->cred (the real_cred pointer) */
	bpf_probe_read_kernel(&cred_ptr, sizeof(cred_ptr), (void *)task +
	                     __builtin_offsetof(struct task_struct, real_cred));
	/* ->uid/gid window */
	bpf_probe_read_kernel(ids, sizeof(ids), (void *)cred_ptr +
	                     __builtin_offsetof(struct cred, uid));

	/* gate: the worker's post-setuid uid (1234) — the ids hop doubles as the gate,
	 * so the 5-call graph (#35 + #113 x4) is unchanged */
	if (ids[0] != 1234)
		return 0;

	/* ->mm (the mm pointer) */
	bpf_probe_read_kernel(&mm_ptr, sizeof(mm_ptr), (void *)task +
	                     __builtin_offsetof(struct task_struct, mm));
	/* ->arg_start/arg_end window */
	bpf_probe_read_kernel(argv, sizeof(argv), (void *)mm_ptr +
	                     __builtin_offsetof(struct mm_struct, arg_start));

	deed_cred_ptr = cred_ptr;
	deed_ids[0] = ids[0]; deed_ids[1] = ids[1];
	deed_mm_ptr = mm_ptr;
	deed_argv[0] = argv[0]; deed_argv[1] = argv[1];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
