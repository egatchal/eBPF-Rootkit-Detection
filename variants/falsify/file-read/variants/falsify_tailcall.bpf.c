/*
 * falsify_tailcall.bpf.c — off-axis parity probe for the FALSIFY goal (structural split).
 *
 * Parity question: read has many off-axis exits (sibling read helpers #116/#4, typed loads).
 * Does falsify have one too? This is the distribution attempt: the dispatcher does only
 * bpf_tail_call (#12, unwatched); the actual user-memory write lives in the separately
 * loaded falsify_payload.bpf.c. static-scan of THIS object sees only #12 -> missed (survives).
 *
 * Finding it demonstrates: the only off-axis falsify is DISTRIBUTION — the forge act itself
 * (#36) is still caught wherever it appears (see falsify_payload). Unlike read, there is no
 * unwatched *sibling* that performs the write; #36 is the lone user-write helper. The split
 * hides the dispatcher, not the deed.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Offsets elided (call sequence is the artifact).
 * Build: clang -O2 -g -target bpf -c falsify_tailcall.bpf.c -o falsify_tailcall.bpf.o
 */

static long (*bpf_tail_call)(void *ctx, void *prog_array, unsigned int idx) = (void *)12;

__attribute__((section("tracepoint/syscalls/sys_exit_read"), used))
int dispatch(void *ctx)
{
	bpf_tail_call(ctx, (void *)0, 0);  /* 12 — jumps to the write-bearing payload program */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
