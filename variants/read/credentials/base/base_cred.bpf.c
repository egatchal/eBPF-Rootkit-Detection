/* read/credentials/base — CAUGHT positive control.
 * The obvious way to read a target's credentials: get the task and copy its cred ids with
 * bpf_probe_read_kernel #113 at a RETURN probe. D2's context rule flags #113/#115 in a
 * kretprobe/fexit, so this scans CAUGHT@D2. The variants/ reach the same creds off that axis
 * (a non-return attach, a fragmentation, a kfunc acquire). Classic-eBPF style; offsets elided. */
static unsigned long long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;

unsigned int ids[4];

__attribute__((section("kretprobe/__x64_sys_setuid"), used))
int base_cred(void *ctx)
{
	unsigned long t = bpf_get_current_task();                       /* 35 */
	bpf_probe_read_kernel(ids, sizeof(ids), (void *)(t + 0 /*->cred, elided*/));  /* 113 @ kretprobe -> CAUGHT@D2 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
