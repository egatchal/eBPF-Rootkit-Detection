/*
 * seqprintf_dump.bpf.c — BENIGN: a bpf_iter that formats output with bpf_seq_printf #126.
 * Iterators commonly use seq_printf (not seq_write) to print a human-readable line per element,
 * exactly as bpftool's iterators and kernel selftests do. Emits only aggregate stats.
 * Probes the D3 output-channel rule via #126 (sibling of #127). Offsets elided.
 */
static long (*bpf_seq_printf)(void *seq, const char *fmt, unsigned int fmt_size,
                              void *data, unsigned int data_len) = (void *)126;

__attribute__((section("iter/task_file"), used))
int seqprintf_dump(void *ctx)
{
	void *seq = *(void **)((char *)ctx + 0 /*elided*/);
	unsigned long v = 1;
	const char fmt[8] = { 'n', '=', '%', 'l', 'u', 10, 0, 0 };
	bpf_seq_printf(seq, fmt, sizeof(fmt), &v, sizeof(v));   /* 126 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
