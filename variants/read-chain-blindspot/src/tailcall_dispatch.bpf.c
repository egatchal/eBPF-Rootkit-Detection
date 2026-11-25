/*
 * tailcall_dispatch.bpf.c — detector-coverage fixture (structural split).
 *
 * Purpose: show that scanning only the program attached to a hook is insufficient. This
 * object calls bpf_tail_call (#12, unwatched) into a prog-array; the read primitive lives
 * in the separately-loaded tailcall_payload.bpf.c. static-scan of this object sees only
 * #12 -> missed. To close the gap a scanner must enumerate the prog-array and scan every
 * installed program together.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id.
 * Build: clang -O2 -g -target bpf -c tailcall_dispatch.bpf.c -o tailcall_dispatch.bpf.o
 */

static long (*bpf_tail_call)(void *ctx, void *prog_array, unsigned int idx) = (void *)12;

__attribute__((section("kprobe/do_sys_openat2"), used))
int dispatch(void *ctx)
{
	bpf_tail_call(ctx, (void *)0, 0);  /* 12 — jumps to a program in a prog-array */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
