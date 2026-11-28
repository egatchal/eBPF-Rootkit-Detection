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
 * Classic-eBPF style (no vmlinux.h); kfunc declared via an inline .ksyms extern (what __ksym
 * expands to). Static-analysis fixture: offsets elided; the call SEQUENCE is the point.
 * Build: clang -O2 -g -target bpf -c kfunc_acquire_read.bpf.c -o kfunc_acquire_read.bpf.o
 */
/* kfunc: acquire a task by pid — BTF-resolved, undefined symbol in .ksyms (not a helper id) */
extern void *bpf_task_from_pid(int pid) __attribute__((section(".ksyms")));

static long (*bpf_task_pt_regs)(void *task) = (void *)175;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;

unsigned long regs, arg;

__attribute__((section("kprobe/__x64_sys_openat"), used))
int kfunc_acquire_read(void *ctx)
{
	void *task = bpf_task_from_pid(0);                       /* kfunc — invisible to id scan */
	regs = bpf_task_pt_regs(task);                          /* 175 — saved frame */
	bpf_probe_read_kernel(&arg, sizeof(arg), (void *)regs); /* 113 — arg from frame */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
