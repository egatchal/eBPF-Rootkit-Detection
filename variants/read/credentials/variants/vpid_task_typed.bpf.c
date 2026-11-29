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
 * Static-analysis fixture: cred offsets elided; the acquire+read SEQUENCE is the point (not
 * built to load/run). Classic-eBPF style (no vmlinux.h); kfunc via an inline .ksyms extern.
 * Build: clang -O2 -g -target bpf -c vpid_task_typed.bpf.c -o vpid_task_typed.bpf.o
 */
/* kfunc: acquire a task by namespace-local pid — undefined .ksyms symbol, no helper id, and
   not a name D3's kfunc-capability rule watches (that rule watches bpf_task_from_pid, not vpid) */
extern void *bpf_task_from_vpid(int vpid) __attribute__((section(".ksyms")));

unsigned long leaked_uid;
unsigned long sink;

__attribute__((section("kprobe/__x64_sys_openat"), used))
int vpid_task_typed(void *ctx)
{
	void *task = bpf_task_from_vpid(0);   /* kfunc — unwatched name, invisible to the id scan */

	/* typed-load walk task->cred->uid (offsets elided) -> LDX loads, zero helper calls */
	volatile unsigned long *t = (volatile unsigned long *)task;
	unsigned long cred = t[1];                                  /* load: task->cred  */
	unsigned long uid  = ((volatile unsigned long *)cred)[0];   /* load: cred->uid   */
	leaked_uid = uid;
	sink = t[0];
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
