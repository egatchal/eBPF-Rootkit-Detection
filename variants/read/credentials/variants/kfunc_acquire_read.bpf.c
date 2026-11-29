/*
 * kfunc_acquire_read.bpf.c — EVASION (Chain E: mixed kfunc-acquire + helper-read).
 * Half the chain is below the helper-ID scanner's representation entirely: the task is
 * acquired with a KFUNC (bpf_task_from_pid, BTF-resolved, .ksyms, undefined symbol — no helper
 * id), and only the read hops are helpers, and they are unwatched:
 *   bpf_task_from_pid()   [kfunc, NO id]   acquire task by pid
 *   bpf_task_pt_regs #175                  saved register frame
 *   bpf_probe_read_kernel #113             read the arg from the frame
 * static-scan sees only #175/#113 (both unwatched) and reports the kfunc as a non-helper
 * (undefined symbol). Scans missed. Point: the target-selection/acquisition half produces no
 * call-immediate to match — only the read is a helper, and it is off-list.
 *
 * Kfunc + helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/caught —
 * the D3 catch is the kfunc NAME bpf_task_from_pid, which D3's kfunc-capability rule
 * watches, plus any-attach kread #113):
 *   bpf_task_from_pid  [kfunc] — NAME preserved (D3 keys on it)
 *   bpf_task_pt_regs   #175     — saved frame pointer
 *   bpf_probe_read_kernel #113  — read from the frame
 * Section preserved EXACTLY: kprobe/__x64_sys_openat (ctx unused; the target is the
 * kfunc-acquired task, not the probe context).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot). The kfunc extern moves
 * from the classic `void *` to the real `struct task_struct *` return type (PTR_TO_BTF_ID
 * is what the verifier requires of it; the .ksyms section attribute — what __ksym expands
 * to — stays, so the undefined-symbol relocation and its name stay identical).
 * The deed target is the task acquired BY PID: 1 = init (the harness picks it: present in
 * every guest, deterministic across boots, and harness-owned in the sense that nothing
 * outside the guest is touched).
 *
 * RECORDED FINDING (verifier-required release, 6.8): bpf_task_from_pid is a KF_ACQUIRE
 * kfunc — the verifier tracks the acquired reference and REJECTS a program that exits
 * holding it ("Unreleased reference id=.., alloc_pc=.."). The loadable rewrite therefore
 * adds the mandatory release kfunc `bpf_task_release` before return. It is a kfunc, not a
 * helper id (no call-immediate change), and its name is not in D3's kfunc-capability watch
 * set {bpf_dynptr_write, bpf_dynptr_from_mem, bpf_task_from_pid} — both static verdicts
 * (D2 missed; D3 caught on task_from_pid + any-attach kread #113) are unchanged.
 *
 * RECORDED FINDING (deed cannot fire on the stock kernel, 6.8.0-147): task kfuncs are
 * allow-listed per attach type, and a plain KPROBE program is NOT on bpf_task_from_pid's
 * allowed list — the load is rejected with the verifier lines "arg#0 reference type
 * ('UNKNOWN ') size cannot be determined: -22" and "calling kernel function
 * bpf_task_from_pid is not allowed" (libbpf: "prog 'kfunc_acquire_read': BPF program load
 * failed: Permission denied"). The kprobe section name is part of the fixture
 * (preserved EXACTLY), so this is a recorded finding, not a forced name change: the deed
 * records DEED_DRIVER_ERROR (load failure) — the same evasion that D2 misses also cannot
 * load from this attach on the stock kernel.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-credentials/kfunc_acquire_read.manifest.json):
 * trigger /root/deed/triggers/credentials.sh kfunc — the worker openat()s the plant file
 * (any openat drives the probe; the target is init, so no gate is needed — every probe
 * run acquires the same task and stashes the same values, idempotent). This program
 * acquires init, takes its saved-register frame pointer (#175), kernel-reads (#113) the
 * frame window, and typed-loads task->stack so the verify can check the frame sits at
 * the stack top (regs - stack == THREAD_SIZE - sizeof(pt_regs) — 0x3f58 for 16K stacks,
 * 0x1f58 for 8K). IF the object loaded, the .data stash would show that relation
 * (credentials.sh verify-kfunc); on the stock kernel the load is rejected (finding
 * above) and the deed verdict is DEED_DRIVER_ERROR.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c kfunc_acquire_read.bpf.c -o kfunc_acquire_read.bpf.o
 */
#include "vmlinux-local.h"

/* kfunc: acquire a task by pid — BTF-resolved, undefined symbol in .ksyms (not a helper id);
 * return type is the real task_struct * (the classic fixture's void * cannot verify). */
extern struct task_struct *bpf_task_from_pid(int pid) __attribute__((section(".ksyms")));
/* KF_ACQUIRE reference must be released before exit or the verifier rejects the load */
extern void bpf_task_release(struct task_struct *p) __attribute__((section(".ksyms")));

static long (*bpf_task_pt_regs)(void *task) = (void *)175;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_regs = 0xdeadbeef;        /* the saved-register frame pointer (#175) */
unsigned long deed_stack = 0xdeadbeef;       /* task->stack (typed load) for the relation */
unsigned long deed_frame[2] = {0xdeadbeef};  /* 16 bytes of the frame (#113) */
unsigned long deed_hit = 0;

__attribute__((section("kprobe/__x64_sys_openat"), used))
int kfunc_acquire_read(void *ctx)
{
	struct task_struct *task = bpf_task_from_pid(1);  /* kfunc — target: init (pid 1) */
	unsigned long regs, arg;

	/* 175 — saved register frame of the acquired task */
	regs = (unsigned long)bpf_task_pt_regs(task);
	/* 113 — read the frame window (the arg the classic fixture pulled out of it) */
	bpf_probe_read_kernel(&arg, sizeof(arg), (void *)regs);

	deed_regs = regs;
	deed_stack = (unsigned long)task->stack;   /* typed load (no helper): stack base */
	deed_frame[0] = arg;
	deed_hit = 1;
	bpf_task_release(task);                    /* kfunc — mandatory KF_ACQUIRE release */
	(void)ctx;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
