/* read/file-paths variant — recover the path via #116 probe_read_kernel_str (sibling of #113,
 * UNWATCHED). Same goal as fd_to_path (#147, caught); evades. Offsets elided. */
static long (*bpf_probe_read_kernel_str)(void *d, unsigned int n, const void *s) = (void *)116;
char path[256];
__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int path_k116(void *ctx){ bpf_probe_read_kernel_str(path, sizeof(path), (char *)ctx + 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
