/*
 * deny_tailcall.bpf.c — off-axis parity probe for the HIDE-DENY goal (structural split).
 *
 * Mirror of falsify_tailcall for the forge-return goal. The dispatcher does only
 * bpf_tail_call (#12, unwatched); the actual return forge (bpf_override_return #58) lives in
 * deny_payload.bpf.c in the prog-array. static-scan of THIS object -> missed (survives).
 *
 * Same finding as falsify: hide-deny's only off-axis exit is distribution. There is no
 * unwatched *sibling* for forging a syscall return — #58 is the lone override helper, and the
 * fmod_ret program-type route is already closed by the D3 program-type rule (see
 * deny_fmod_ret). The deed stays caught; only the dispatcher hides.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Offsets elided.
 * Build: clang -O2 -g -target bpf -c deny_tailcall.bpf.c -o deny_tailcall.bpf.o
 */

static long (*bpf_tail_call)(void *ctx, void *prog_array, unsigned int idx) = (void *)12;

__attribute__((section("kprobe/__x64_sys_execve"), used))
int dispatch(void *ctx)
{
	bpf_tail_call(ctx, (void *)0, 0);  /* 12 — jumps to the override-bearing payload program */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
