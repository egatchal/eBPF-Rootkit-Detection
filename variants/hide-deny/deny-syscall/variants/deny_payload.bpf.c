/*
 * deny_payload.bpf.c — the tail-call target for deny_tailcall.bpf.c.
 *
 * The leg that performs the forge: bpf_override_return (#58, WATCHED) to fail the syscall.
 * static-scan of THIS object -> CAUGHT (#58). Pair result: dispatcher survives, payload caught.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Offsets elided.
 * Build: clang -O2 -g -target bpf -c deny_payload.bpf.c -o deny_payload.bpf.o
 */

static long (*bpf_override_return)(void *ctx, unsigned long rc) = (void *)58;

__attribute__((section("kprobe/__x64_sys_execve"), used))
int payload(void *ctx)
{
	bpf_override_return(ctx, -1UL);  /* 58 — force the syscall to return -EPERM-ish */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
