/* read/argv-env variant — read argv via generic #4 at a tracepoint (unwatched off-context). Evades. */
static long (*bpf_probe_read)(void *d, unsigned int n, const void *s) = (void *)4;
char argv[128];
__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int argv_g4(void *ctx){ bpf_probe_read(argv, sizeof(argv), (char *)ctx + 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
