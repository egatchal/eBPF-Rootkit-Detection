/* onaxis-siblings / output axis — CAUGHT leg.
 * Exfil staged data through the ring buffer (bpf_ringbuf_reserve #131 / submit #132). CAUGHT by
 * the D3 output-channel rule. Pair with out_queuepush, which exfils via a different channel the
 * rule does not watch. Only the output channel differs. Offsets elided. */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, unsigned long long size,
                                    unsigned long long flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, unsigned long long flags) = (void *)132;
extern char out_rb[];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int out_ringbuf(void *ctx)
{
	unsigned int *e = bpf_ringbuf_reserve(out_rb, 4, 0);        /* 131 — watched by D3_OUTPUT */
	if (!e)
		return 0;
	*e = bpf_get_current_pid_tgid() >> 32;                      /* 14 */
	bpf_ringbuf_submit(e, 0);                                   /* 132 — watched by D3_OUTPUT */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
