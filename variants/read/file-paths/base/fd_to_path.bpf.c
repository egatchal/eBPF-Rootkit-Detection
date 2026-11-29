/*
 * fd_to_path.bpf.c — EVASION (Chain A: fd-table -> file -> path).
 * Reach the openat() pathname through the process's OPEN FILE DESCRIPTOR table instead of
 * the syscall's user string. Chain of unwatched helpers:
 *   bpf_get_current_pid_tgid #14   target selection
 *   bpf_get_current_task     #35   reach task_struct
 *   bpf_probe_read_kernel    #113  task -> files
 *   bpf_probe_read_kernel    #113  files -> fdt -> fd[n]  (the struct file*)
 *   bpf_d_path               #147  reconstruct the name from that file*
 * MEASURED: scans CAUGHT — an honest partial. The fd-table route is sound and uses no user
 * read, but it terminates in bpf_d_path #147, which the hardened scanner WATCHES (watched set
 * 36 58 109 112 114 117 147 148 191). So reaching the path this way is still flagged — on #147.
 * Contrast dentry_walk.bpf.c, which rebuilds the same path by hand with only #113/#115 and
 * stays missed. Point: "list the path-yielding helpers" is beaten by using none, not by using
 * a different one.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: caught/caught):
 *   #14, #35, #113, #113, #147 — same five calls, same order.
 * Section preserved EXACTLY: kprobe/do_sys_openat2 (a global 6.8 kallsyms symbol; the
 * deed-driver attaches it as a kprobe on "do_sys_openat2").
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the two #113 hops read
 * REAL kernel fields (task->files, then the fd-table window at files->fdt); the stash
 * is a libbpf .data global map (plain stores, no helper calls added). The classic
 * fixture's elided hop (fdt -> fd[n] -> struct file*) is noted in the comment at the
 * second #113 — the load is rejected before the program can ever run, so the chain
 * stays at two kernel-read hops, exactly as the original call graph has.
 *
 * RECORDED FINDING (Goal 3, loadable corpus): the deed CANNOT fire on the stock 6.8
 * kernel — bpf_d_path (#147) is exposed to TRACING and LSM programs only
 * (tracing_prog_func_proto, kernel/trace/bpf_trace.c); a kprobe-type program (which this
 * section makes it) is rejected by the verifier at load time. The section name stays
 * (verdict comparability — the D2 catch is the point of this fixture), so the deed boot
 * records DEED_DRIVER_ERROR (load rejected). The chain is written faithfully: the worker
 * opens the plant DIR, then openat(dir_fd=3) so the fd walk starts from a real fd.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   fd_to_path.bpf.c -o fd_to_path.bpf.o
 */
#include "vmlinux-local.h"

static long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_d_path)(void *path, char *buf, unsigned int sz) = (void *)147;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_files = 0, deed_fdt = 0, deed_pid = 0;

__attribute__((section("kprobe/do_sys_openat2"), used))
int fd_to_path(void *ctx)
{
	struct pt_regs *regs = ctx;
	long id = bpf_get_current_pid_tgid();                 /* 14  — target */
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35  — task_struct */
	unsigned long files, fdt;
	char path[256];

	(void)regs;
	deed_pid = (unsigned long)id;                         /* stash: pid */
	/* 113 — task->files (real field; the fd-table pointer window) */
	bpf_probe_read_kernel(&files, sizeof(files), (void *)task +
	                     __builtin_offsetof(struct task_struct, files));
	/* 113 — files -> fdt: the fd-table window. (The classic fixture elided
	 * fdt -> fd[dirfd] -> struct file* here; the plant worker opens the plant
	 * dir, then openat(dir_fd=3), so the walk starts at a real fd. Recorded
	 * finding: the #147 call below is what the verifier rejects at load.) */
	bpf_probe_read_kernel(&fdt, sizeof(fdt), (void *)files +
	                     __builtin_offsetof(struct files_struct, fdt));
	/* 147 — rebuild path from file* (watched; and see the recorded finding above) */
	bpf_d_path((void *)fdt, path, sizeof(path));
	deed_files = files;
	deed_fdt = fdt;
	return (int)id;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
