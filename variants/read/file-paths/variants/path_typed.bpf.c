/* read/file-paths variant — recover the path info with direct typed loads, NO helper call.
 * Unreachable by any helper rule (scans "(no calls)"). Offsets elided in the classic fixture.
 *
 * Call graph preserved EXACTLY: ZERO helper calls (the fixture's point — nothing for a
 * helper scanner to key on). Pre-rewrite row: missed/missed.
 * Section preserved EXACTLY: fexit/do_sys_openat2 (the deed-driver attaches it as an
 * fexit on "do_sys_openat2"; the section string is what the manifest symbol must match).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the fexit ctx is typed
 * as the raw [args..., ret] layout of
 *   long do_sys_openat2(int dfd, const char __user *filename, struct open_how *how)
 * (RECORDED FINDING: on 6.8 the fexit ctx is the args in order with the return value
 * LAST — arg#0 dfd at offset 0, and every ctx read must be a full 8-byte qword load
 * or the verifier rejects it: "invalid bpf_context access ... size 4 must be 8";
 * reading the int dfd field as 4 bytes off=8 hit arg#1, the filename pointer)
 * and the "typed loads" walk REAL kernel memory — no probe helper anywhere.
 *
 * RECORDED FINDING (kernel-vs-user, 6.8): the classic fixture walked the open_how block
 * with raw dereferences, but do_sys_openat2's `how` (like `filename`) is a USER pointer —
 * a direct LDX through it is rejected by the verifier ("invalid mem access") on 6.8; only
 * #112/#114/#148-class helpers may touch user memory, and adding one would break the
 * fixture's "(no calls)" point. The loadable deed therefore types the reachable kernel
 * words only: dfd (AT_FDCWD) and the syscall's return (the new fd).
 *
 * DEED (manifest isolated-vm/deed/manifests/read-file-paths/path_typed.manifest.json):
 * trigger /root/deed/triggers/file-paths.sh typed — the worker (python3) openat(2)s the
 * plant file via raw syscall with the canary flags 0x643 while holding AT_FDCWD, and
 * records the fd it got. This program gates on dfd==AT_FDCWD and stashes dfd + the
 * return fd. Verified: the .data stash shows dfd = -100 and the same fd the worker
 * recorded (file-paths.sh verify-typed reads the worker's fd file and matches the
 * map dump's little-endian bytes).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c path_typed.bpf.c -o path_typed.bpf.o */
#include "vmlinux-local.h"

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_dfd = 0xdeadbeef;
unsigned long deed_ret = 0xdeadbeef;
unsigned long deed_hit = 0xdeadbeefdeadbeef;

/* fexit ctx of do_sys_openat2: raw layout [args..., ret] — arg#0 dfd at 0, ret LAST */
struct fexit_do_sys_openat2_ctx {
	unsigned long dfd;              /* arg#0 slot — full qword load (see FINDING) */
	const char *filename;          /* arg#1 — USER pointer, never dereferenced */
	struct open_how *how;           /* arg#2 — USER pointer, never dereferenced */
	long ret;                       /* the return value, LAST */
};

__attribute__((section("fexit/do_sys_openat2"), used))
int path_typed(void *ctx)
{
	struct fexit_do_sys_openat2_ctx *c = ctx;
	unsigned long dfd_slot = c->dfd;  /* typed 8-byte load (no helper) */
	long ret = c->ret;                /* typed 8-byte load (no helper) */
	int dfd = (int)dfd_slot;          /* the int arg the worker passed */

	/* gate: the worker's openat(2) from AT_FDCWD (typed loads, zero helpers).
	 * filename/how are USER pointers — see the RECORDED FINDING above. */
	if (dfd != -100 || ret < 0)
		return 0;

	deed_dfd = (unsigned long)(long)dfd;   /* -100 -> 0xffff...9c */
	deed_ret = (unsigned long)ret;
	deed_hit = 0x1357135713571357;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";