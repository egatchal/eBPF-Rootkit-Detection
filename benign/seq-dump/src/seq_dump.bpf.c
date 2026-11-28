/*
 * seq_dump.bpf.c — BENIGN bpf_iter program that dumps stats via seq_write.
 *
 * Legitimate use: a bpf_iter program walks a kernel collection and writes a line per element to
 * a seq file with bpf_seq_write #127, which user space reads by cat-ing the iter's pinned fd.
 * This is the normal, documented way iterators produce output (kernel selftests and bpftool's
 * own iterators do exactly this). It emits only aggregate stats; it reads no user memory.
 *
 * Why it belongs in the benign suite: it outputs with bpf_seq_write #127 — the same non-ringbuf,
 * non-perf output channel the malicious `variants/deep-read-chains/iter_seq` and
 * `variants/chain-variety/read_stack_btf_seq` use to get data out without an exfil helper. Benign
 * mirror of "output via seq_write."
 *
 * Measurement role: current detectors do NOT flag it (#127 unwatched) — 0 FP. The proposed
 * Stage-3 **output-channel rule** WOULD flag it alongside ringbuf. Together with
 * `benign/ringbuf-telemetry`, this shows the output-channel lever false-positives the two most
 * common legitimate output paths.
 *
 * Classic-eBPF style; no vmlinux.h. Iter context layout elided (static fixture).
 * Build: clang -O2 -g -target bpf -c seq_dump.bpf.c -o seq_dump.bpf.o
 */
static long (*bpf_seq_write)(void *seq, const void *data, unsigned int len) = (void *)127;

struct line { unsigned long id; unsigned long value; };

__attribute__((section("iter/task"), used))
int seq_dump(void *ctx)
{
	/* ctx->seq is the seq_file handle; offset elided — static fixture */
	void *seq = *(void **)((char *)ctx + 0 /*elided*/);
	struct line ln = { .id = 1, .value = 42 };    /* aggregate stat, not foreign data */
	bpf_seq_write(seq, &ln, sizeof(ln));          /* 127 — normal iterator output */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
