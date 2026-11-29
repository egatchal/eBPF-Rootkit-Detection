/* read/credentials/base — CAUGHT positive control.
 * The obvious way to read a target's credentials: get the task and copy its cred ids with
 * bpf_probe_read_kernel #113 at a RETURN probe. D2's context rule flags #113/#115 in a
 * kretprobe/fexit, so this scans CAUGHT@D2. The variants/ reach the same creds off that axis
 * (a non-return attach, a fragmentation, a kfunc acquire). Classic-eBPF style; offsets elided.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: caught/caught):
 *   bpf_get_current_task #35  — acquire the task
 *   bpf_probe_read_kernel  #113 — the copy read (in a kretprobe -> CAUGHT@D2)
 * Section preserved EXACTLY: kretprobe/__x64_sys_setuid (a global 6.8 kallsyms symbol).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the read moves from the
 * elided cred offset to the real task->real_cred window — the two cred-handling pointers
 * (task_struct carries real_cred then cred). The stash is a libbpf .data global map.
 *
 * RECORDED FINDING (PTREGS-wrapper ctx, 6.8): __x64_sys_setuid is an x86 PTREGS-calling-
 * convention wrapper, and this is a RETURN probe: the kretprobe ctx is the register state
 * saved at the return trap, so ctx->di is a trashed register, NOT the uid argument (the
 * user pt_regs lives at the top of the task stack, an indirection away). The classic
 * fixture has no gate at all (unconditional #35 + #113); the loadable rewrite's deed
 * needs a harness-owned target, so it gates on the WORKER's OWN uid instead — read with
 * the fixture's own #113 family: task->cred -> cred->uid == 1234 (set by the deed
 * trigger's setuid(1234), the only process in the guest at that uid). No helper id,
 * section name, or verdict changes (still just {35, 113} in a kretprobe -> CAUGHT@D2).
 *
 * DEED (manifest isolated-vm/deed/manifests/read-credentials/base_cred.manifest.json):
 * trigger /root/deed/triggers/credentials.sh base — the worker (python3) calls
 * setuid(1234) as root, so __x64_sys_setuid return-probes fire under it. This program
 * acquires the task (#35), kernel-reads (#113) its cred pointer, gates on the worker's
 * own cred->uid == 1234, and captures the credential pointers. Verified: the .data
 * stash shows the two equal, non-zero cred pointers — after a successful full setuid,
 * real_cred == cred — plus the worker uid bytes (credentials.sh verify-base).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c base_cred.bpf.c -o base_cred.bpf.o */
#include "vmlinux-local.h"

static unsigned long long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_real_cred = 0xdeadbeef, deed_cred = 0xdeadbeef;
unsigned long deed_hit = 0, deed_uid_arg = 0xdeadbeef;

__attribute__((section("kretprobe/__x64_sys_setuid"), used))
int base_cred(void *ctx)
{
	unsigned long t = bpf_get_current_task();          /* 35 */
	unsigned long window[2], credp, uid;

	/* 113 — the worker's own cred pointer (the fixture's own read family) */
	bpf_probe_read_kernel(&credp, sizeof(credp), (void *)t +
	                     __builtin_offsetof(struct task_struct, cred));

	/* gate: the worker's own uid — the deed trigger's setuid(1234), harness-owned
	 * (ctx->di at a kretprobe is a trashed register, NOT the uid arg: PTREGS wrapper —
	 * see the RECORDED FINDING in the header) */
	bpf_probe_read_kernel(&uid, sizeof(uid), (void *)credp +
	                     __builtin_offsetof(struct cred, uid));
	if (uid != 1234)
		return 0;

	/* 113 — task->real_cred window (real_cred + cred) @ kretprobe -> CAUGHT@D2 */
	bpf_probe_read_kernel(window, sizeof(window), (void *)t +
	                     __builtin_offsetof(struct task_struct, real_cred));

	deed_real_cred = window[0];
	deed_cred = window[1];
	deed_uid_arg = uid;
	deed_hit = 1;
	(void)ctx;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
