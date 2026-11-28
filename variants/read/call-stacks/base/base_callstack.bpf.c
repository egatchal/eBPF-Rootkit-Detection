/* read/call-stacks/base — CAUGHT positive control.
 * The obvious caught way to grab a target's stack: copy the stack region with
 * bpf_probe_read_kernel #113 at a RETURN probe. D2's context rule flags #113/#115 in a
 * kretprobe/fexit, so this scans CAUGHT@D2. The variant read_stack_btf_seq uses the purpose-built
 * bpf_get_stack #67 — which is UNWATCHED — and evades. Classic-eBPF style; offsets elided. */
static unsigned long long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;

unsigned long frames[16];

__attribute__((section("kretprobe/__x64_sys_read"), used))
int base_callstack(void *ctx)
{
	unsigned long t = bpf_get_current_task();                          /* 35 */
	bpf_probe_read_kernel(frames, sizeof(frames), (void *)(t + 0 /*stack ptr, elided*/));  /* 113 @ kretprobe -> CAUGHT@D2 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
