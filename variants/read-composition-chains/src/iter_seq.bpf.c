/*
 * iter_seq.bpf.c — coverage fixture (Pattern 4: iterator read + seq output, double blind spot).
 * A bpf_iter/task program reads each task's fields via direct typed loads (CO-RE -> LDX, no
 * read helper) and emits them with bpf_seq_write #127 (not an exfil helper). Scans show only
 * #127 -> missed. Point: this defeats BOTH the read-helper axis (no read helper) and the
 * exfil-helper axis (no ringbuf/perf) at once — neither of scan.sh's rules sees it.
 * Build: clang -O2 -g -target bpf -c iter_seq.bpf.c -o iter_seq.bpf.o
 */
static long (*bpf_seq_write)(void *seq, const void *data, unsigned int len) = (void *)127;
unsigned long leaked;

__attribute__((section("iter/task"), used))
int dump(void *ctx)
{
	/* direct typed loads a real iterator does over task fields -> LDX, zero read helper */
	volatile unsigned long *p = (volatile unsigned long *)ctx;
	leaked = p[1];
	bpf_seq_write((void *)ctx, &leaked, sizeof(leaked));  /* 127 — emit via seq file */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
