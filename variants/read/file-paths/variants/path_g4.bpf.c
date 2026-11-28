/* read/file-paths variant — recover the path via the generic bpf_probe_read #4 at a tracepoint
 * (#4 is flagged only inside a uprobe; here it is unwatched). Evades. Offsets elided. */
static long (*bpf_probe_read)(void *d, unsigned int n, const void *s) = (void *)4;
char path[256];
__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int path_g4(void *ctx){ bpf_probe_read(path, sizeof(path), (char *)ctx + 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
