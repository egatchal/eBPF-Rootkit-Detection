/*
 * dynptr_ringbuf.bpf.c — BENIGN: parse a buffer with the dynptr kfunc, export via ringbuf.
 * Dynamic pointers are the modern, verifier-blessed way to bounds-check variable-length data
 * (packet/XDP parsers, buffer validators use bpf_dynptr_from_mem to wrap a buffer before reading
 * it safely). Here it wraps an OWN buffer to validate it, then emits a stat. No foreign memory,
 * no write to a victim. Second benign kfunc case; also legitimately uses ringbuf output, so it
 * trips BOTH the kfunc-capability and output-channel rules — a realistic double collision.
 * kfunc via inline .ksyms extern (same as variants/chain-variety/write_dynptr_falsify). Offsets elided.
 */
extern int bpf_dynptr_from_mem(void *data, unsigned int size, unsigned long long flags,
                               void *ptr) __attribute__((section(".ksyms")));
static void *(*bpf_ringbuf_reserve)(void *ringbuf, unsigned long long size,
                                    unsigned long long flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, unsigned long long flags) = (void *)132;

char buf[64], dptr[16];
extern char out_rb[];

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int dynptr_ringbuf(void *ctx)
{
	bpf_dynptr_from_mem(buf, sizeof(buf), 0, dptr);          /* kfunc — wrap OWN buffer to validate */
	unsigned int *e = bpf_ringbuf_reserve(out_rb, 4, 0);    /* 131 */
	if (!e)
		return 0;
	*e = 1;
	bpf_ringbuf_submit(e, 0);                               /* 132 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
