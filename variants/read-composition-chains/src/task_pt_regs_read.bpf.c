/*
 * task_pt_regs_read.bpf.c — coverage fixture (Pattern 3: register-frame argument capture).
 * bpf_task_pt_regs #175 returns the saved register frame holding the syscall's user-pointer
 * args; a following probe_read_kernel #113 pulls the arg out of that frame instead of the
 * live ctx. #175 is unflagged, and #113 here is in a kprobe (entry) — not kretprobe/fexit —
 * so the attach-point rule does not fire. Scans missed.
 * Build: clang -O2 -g -target bpf -c task_pt_regs_read.bpf.c -o task_pt_regs_read.bpf.o
 */
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_task_pt_regs)(void *task) = (void *)175;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
unsigned long regs_ptr, arg;

__attribute__((section("kprobe/__x64_sys_openat"), used))
int grab(void *ctx)
{
	unsigned long task = (unsigned long)bpf_get_current_task();   /* 35 */
	regs_ptr = bpf_task_pt_regs((void *)task);                    /* 175 — saved regs */
	bpf_probe_read_kernel(&arg, sizeof(arg), (void *)regs_ptr);   /* 113 — arg from frame */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
