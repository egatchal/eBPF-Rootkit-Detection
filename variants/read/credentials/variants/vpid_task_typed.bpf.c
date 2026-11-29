/*
 * vpid_task_typed.bpf.c — EVASION (combination: unwatched kfunc acquire + NO-call read).
 * Survives D2 AND full D3 — the acquisition uses a kfunc the name-list does not cover, and
 * the read uses no call at all.
 *
 * The existing kfunc_acquire_read fixture is caught once hardening is on: it acquires with
 * bpf_task_from_pid — a name D3's kfunc-capability rule watches — and reads with #113, which
 * D3's any-attach-kread rule watches. This variant swaps BOTH legs off the hardened list:
 *   bpf_task_from_vpid()  [kfunc]  — a sibling of the watched bpf_task_from_pid, acquiring a
 *                                    task by its namespace-local pid; the name is NOT in D3's
 *                                    {dynptr_write, dynptr_from_mem, task_from_pid} set, so
 *                                    D3:kfunc-cap does not fire. Undefined .ksyms symbol -> no
 *                                    helper id to match either.
 *   typed-load cred walk          — follow task->cred->uid with direct pointer dereferences,
 *                                    compiled to BPF_LDX loads, NOT a read helper. No call, so
 *                                    D3:any-attach-kread has nothing to flag.
 * static-scan sees one kfunc/extern call (reported "not a helper") and otherwise "(no calls)"
 * on the read -> 0 flagged. Scans MISSED at D2 and under full D3.
 *
 * Point: hardening a watchlist by kfunc *name* and by read-helper *id* still misses the same
 * capability reached through an unwatched sibling name plus a helper-free typed load. The
 * name list and the id list are both point defenses; the sibling + typed-load pair is off both.
 *
 * Kfunc + call graph (preserved EXACTLY by the rewrite; pre-rewrite row: missed/missed):
 *   bpf_task_from_vpid  [kfunc] — NAME preserved (undefined .ksyms symbol, no helper id)
 *   ...and ZERO helper calls — the fixture's point ("(no calls)" must stay).
 * Section preserved EXACTLY: kprobe/__x64_sys_openat.
 *
 * RECORDED FINDING (verifier-required release, 6.8): bpf_task_from_vpid is a KF_ACQUIRE
 * kfunc — the verifier tracks the acquired reference and REJECTS a program that exits
 * holding it ("Unreleased reference id=.., alloc_pc=.."). The loadable rewrite therefore
 * adds the mandatory release kfunc `bpf_task_release` before return. The fixture's point
 * is intact: bpf_task_release is a kfunc, not a helper id — the READ still uses zero
 * helper calls (the "(no calls)" property is about read helpers/call-immediates, and
 * there are still none), and its name is not in D3's kfunc-capability watch set
 * {bpf_dynptr_write, bpf_dynptr_from_mem, bpf_task_from_pid}. Both static verdicts
 * (D2 missed, D3 missed) are unchanged.
 *
 * RECORDED FINDING (deed cannot fire on the stock kernel, 6.8.0-147): bpf_task_from_vpid
 * does not exist in this kernel's BTF — the load is rejected before any verifier pass
 * with "libbpf: extern (func ksym) 'bpf_task_from_vpid': not found in kernel or module
 * BTFs" (the name is preserved EXACTLY as the fixture's evasion surface, so this is a
 * recorded finding, not a forced name change): the deed records DEED_DRIVER_ERROR.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot). The kfunc extern moves
 * from the classic `void *` to the real `struct task_struct *` return type (PTR_TO_BTF_ID
 * is what the verifier requires; the .ksyms section attribute stays, so the
 * undefined-symbol relocation and its name stay identical), and the "elided offsets"
 * become real typed loads: task->cred, cred->uid/cred->gid (kuid_t/kgid_t .val),
 * task->comm, task->pid.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-credentials/vpid_task_typed.manifest.json):
 * trigger /root/deed/triggers/credentials.sh vpid — the worker openat()s the plant file
 * (any openat drives the probe; the target is the vpid-1 task in the driver's pid
 * namespace — init — deterministic and idempotent, no gate needed). This program
 * acquires init by vpid and typed-loads its credentials + comm. IF the object loaded,
 * the .data stash would show uid 0, gid 0, pid 1, and the init comm ("systemd" on the
 * Ubuntu 24.04 cloud image) (credentials.sh verify-vpid); on the stock kernel the load
 * is rejected (finding above) and the deed verdict is DEED_DRIVER_ERROR.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c vpid_task_typed.bpf.c -o vpid_task_typed.bpf.o
 */
#include "vmlinux-local.h"

/* kfunc: acquire a task by namespace-local pid — undefined .ksyms symbol, no helper id, and
   not a name D3's kfunc-capability rule watches (that rule watches bpf_task_from_pid, not vpid);
   return type is the real task_struct * (the classic fixture's void * cannot verify). */
extern struct task_struct *bpf_task_from_vpid(int vpid) __attribute__((section(".ksyms")));
/* KF_ACQUIRE reference must be released before exit or the verifier rejects the load */
extern void bpf_task_release(struct task_struct *p) __attribute__((section(".ksyms")));

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long leaked_uid = 0xdeadbeef, leaked_gid = 0xdeadbeef;
char leaked_comm[16] = "UNSET";
unsigned long sink = 0xdeadbeef, deed_hit = 0;

__attribute__((section("kprobe/__x64_sys_openat"), used))
int vpid_task_typed(void *ctx)
{
	struct task_struct *task = bpf_task_from_vpid(1);   /* kfunc — unwatched name */
	int i;

	if (!task)
		return 0;

	/* typed-load walk task->cred->uid/gid (LDX loads, zero helper calls) */
	leaked_uid = (unsigned long)task->cred->uid.val;
	leaked_gid = (unsigned long)task->cred->gid.val;
	sink = (unsigned long)task->pid;
	for (i = 0; i < 16; i++)
		leaked_comm[i] = task->comm[i];
	deed_hit = 1;
	bpf_task_release(task);   /* kfunc — mandatory KF_ACQUIRE release; read still "(no calls)" */
	(void)ctx;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
