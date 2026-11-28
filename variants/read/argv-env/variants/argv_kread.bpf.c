/* read/argv-env variant — read argv from mm->arg_start via #113 kernel read at a tracepoint
 * (a non-return attach). Same goal as base_argv (#112, caught). Offsets elided. */
static long (*bpf_probe_read_kernel)(void *d, unsigned int n, const void *s) = (void *)113;
char argv[128];
__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int argv_kread(void *ctx){ bpf_probe_read_kernel(argv, sizeof(argv), (char *)ctx + 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
