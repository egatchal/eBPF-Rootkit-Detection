/*
 * cred_walk.bpf.c — coverage fixture (Pattern 2: deep kernel-structure walk).
 * get_current_task #35, then a chain of probe_read_kernel #113 hops (task -> cred -> ids,
 * or task -> mm -> arg_start) reconstructs credentials/arguments from the kernel side.
 *
 * Attached at a NON-return point (raw_tracepoint), so scan.sh's attach-point rule — which
 * flags #113/#115 only in kretprobe/fexit — does NOT fire. Scans missed even after the fix.
 * Point: the kernel-read chain evades the return-probe rule just by choosing an entry/
 * tracepoint attach, and it reaches higher-value data (creds) than a pathname.
 * Build: clang -O2 -g -target bpf -c cred_walk.bpf.c -o cred_walk.bpf.o
 */
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
unsigned long cred_ptr, ids, mm_ptr, argv;

__attribute__((section("raw_tracepoint/sys_enter"), used))
int walk(void *ctx)
{
	unsigned long task = (unsigned long)bpf_get_current_task();  /* 35 */
	bpf_probe_read_kernel(&cred_ptr, sizeof(cred_ptr), (void *)task);        /* ->cred */
	bpf_probe_read_kernel(&ids, sizeof(ids), (void *)cred_ptr);             /* ->uid/gid */
	bpf_probe_read_kernel(&mm_ptr, sizeof(mm_ptr), (void *)task);           /* ->mm */
	bpf_probe_read_kernel(&argv, sizeof(argv), (void *)mm_ptr);             /* ->arg_start */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
