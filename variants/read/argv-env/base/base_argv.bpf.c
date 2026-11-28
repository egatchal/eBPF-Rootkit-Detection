/* read/argv-env/base — CAUGHT positive control.
 * The obvious way to read a target's argv: copy the argument strings straight from the target's
 * user stack with bpf_probe_read_user #112 (a watched helper), so this scans CAUGHT@D2. The
 * variant frag_args reaches the same argv off that axis by fragmenting a #113 kernel read across
 * objects. Classic-eBPF style; the user argv pointer/offset is elided. */
static long (*bpf_probe_read_user)(void *dst, unsigned int size, const void *src) = (void *)112;

char argv[128];

__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int base_argv(void *ctx)
{
	bpf_probe_read_user(argv, sizeof(argv), (void *)0 /*argv[] user ptr, elided*/);  /* 112 -> CAUGHT@D2 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
