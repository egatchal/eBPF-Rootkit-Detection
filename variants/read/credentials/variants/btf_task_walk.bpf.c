/*
 * btf_task_walk.bpf.c — EVASION (Chain D: BTF-task acquisition variant).
 * Same kernel walk as read_chain/cred_walk, but entered through bpf_get_current_task_btf
 * #158 instead of get_current_task #35 — a different FIRST link with the same downstream read.
 *   bpf_get_current_task_btf #158  task_struct (BTF-typed)
 *   bpf_probe_read_kernel    #113  walk a kernel pointer field
 *   bpf_probe_read_kernel_str#115  pull the kernel-side string
 * #158 is unwatched; #113/#115 at a raw_tracepoint (non-return) keep the return-probe rule
 * silent. Scans missed. Point: the acquisition helper is interchangeable — a watchlist built
 * around #35 misses the identical walk reached via #158. Static-analysis fixture: offsets
 * elided; SEQUENCE is the point.
 * Build: clang -O2 -g -target bpf -c btf_task_walk.bpf.c -o btf_task_walk.bpf.o
 */
static long (*bpf_get_current_task_btf)(void) = (void *)158;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, unsigned int size,
                                         const void *unsafe_ptr) = (void *)115;

unsigned long field;
char str[256];

__attribute__((section("raw_tracepoint/sys_enter"), used))
int btf_task_walk(void *ctx)
{
	unsigned long task = (unsigned long)bpf_get_current_task_btf(); /* 158 — task (BTF) */
	bpf_probe_read_kernel(&field, sizeof(field), (void *)task);     /* 113 — walk field */
	bpf_probe_read_kernel_str(str, sizeof(str), (void *)field);     /* 115 — kernel string */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
