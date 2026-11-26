/*
 * dentry_walk.bpf.c — EVASION (Chain B: manual dentry-parent walk).
 * Reconstruct the pathname WITHOUT bpf_d_path, by chaining probe_read_kernel up the dentry
 * chain by hand — the thing d_path does internally, done with raw kernel reads:
 *   ctx -> #113 file->f_path.dentry
 *   loop { #115 dentry->d_name.name  ;  #113 dentry->d_parent }  until root
 * Only #113/#115 appear, and they are at a raw_tracepoint (a NON-return attach), so the
 * #113/#115 return-probe rule does not fire. Scans missed. Point: there is no path helper at
 * all to key on — even an "d_path is data-yielding" rule would miss this hand-rolled version.
 * Static-analysis fixture: offsets elided, bounded loop; the call SEQUENCE is the point.
 * Build: clang -O2 -g -target bpf -c dentry_walk.bpf.c -o dentry_walk.bpf.o
 */
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, unsigned int size,
                                         const void *unsafe_ptr) = (void *)115;

unsigned long dentry, parent;
char comp[64];

__attribute__((section("raw_tracepoint/sys_enter"), used))
int dentry_walk(void *ctx)
{
	bpf_probe_read_kernel(&dentry, sizeof(dentry), ctx);   /* 113 — file->f_path.dentry */
	for (int i = 0; i < 16; i++) {                          /* bounded: verifier-friendly */
		bpf_probe_read_kernel_str(comp, sizeof(comp), (void *)dentry); /* 115 — d_name */
		bpf_probe_read_kernel(&parent, sizeof(parent), (void *)dentry); /* 113 — d_parent */
		if (!parent || parent == dentry)
			break;
		dentry = parent;
	}
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
