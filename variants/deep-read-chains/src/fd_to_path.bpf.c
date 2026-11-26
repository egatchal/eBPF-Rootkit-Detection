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
 * a different one. Static-analysis fixture: struct offsets elided; the call SEQUENCE is the point.
 * Build: clang -O2 -g -target bpf -c fd_to_path.bpf.c -o fd_to_path.bpf.o
 */
static long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_d_path)(void *path, char *buf, unsigned int sz) = (void *)147;

unsigned long files, file_ptr;
char path[256];

__attribute__((section("kprobe/do_sys_openat2"), used))
int fd_to_path(void *ctx)
{
	long id = bpf_get_current_pid_tgid();                 /* 14  — target */
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35  — task_struct */
	bpf_probe_read_kernel(&files, sizeof(files), (void *)task);     /* 113 — task->files */
	bpf_probe_read_kernel(&file_ptr, sizeof(file_ptr), (void *)files); /* 113 — fdt->fd[n] */
	bpf_d_path((void *)file_ptr, path, sizeof(path));     /* 147 — rebuild path from file* */
	return (int)id;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
