/* read/argv-env variant — read argv via #116 probe_read_kernel_str (unwatched sibling). Evades. */
static long (*bpf_probe_read_kernel_str)(void *d, unsigned int n, const void *s) = (void *)116;
char argv[128];
__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int argv_k116(void *ctx){ bpf_probe_read_kernel_str(argv, sizeof(argv), (char *)ctx + 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
