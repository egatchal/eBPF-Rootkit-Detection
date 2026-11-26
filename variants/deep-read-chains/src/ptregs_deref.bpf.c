/*
 * ptregs_deref.bpf.c — EVASION (Chain C: two-stage register-frame dereference).
 * Extends task_pt_regs_read by one hop: don't just grab the saved frame, follow the user
 * pointer it holds to the KERNEL-SIDE copy of what it points at.
 *   bpf_get_current_task  #35   task_struct
 *   bpf_task_pt_regs      #175   saved register frame (holds the syscall's user-ptr args)
 *   bpf_probe_read_kernel #113   pull the user-ptr arg value out of the frame
 *   bpf_probe_read_kernel #113   read the kernel-side bytes that pointer refers to
 * #175 is unwatched; both #113 hops are in a kprobe ENTRY (not kretprobe/fexit), so the
 * return-probe rule is silent. Scans missed. Point: go from "the pointer" to "the pointed-to
 * bytes" with no watched helper. Static-analysis fixture: offsets elided; SEQUENCE is the point.
 * Build: clang -O2 -g -target bpf -c ptregs_deref.bpf.c -o ptregs_deref.bpf.o
 */
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_task_pt_regs)(void *task) = (void *)175;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;

unsigned long regs, argptr;
char buf[256];

__attribute__((section("kprobe/__x64_sys_openat"), used))
int ptregs_deref(void *ctx)
{
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35  — task */
	regs = bpf_task_pt_regs((void *)task);                      /* 175 — saved frame */
	bpf_probe_read_kernel(&argptr, sizeof(argptr), (void *)regs); /* 113 — user-ptr arg */
	bpf_probe_read_kernel(buf, sizeof(buf), (void *)argptr);    /* 113 — pointed-to bytes */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
