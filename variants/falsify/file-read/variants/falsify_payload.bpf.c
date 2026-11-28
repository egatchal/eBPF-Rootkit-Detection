/*
 * falsify_payload.bpf.c — the tail-call target for falsify_tailcall.bpf.c.
 *
 * This is the leg that performs the forge: bpf_probe_write_user (#36, WATCHED). Loaded into
 * the prog-array the dispatcher jumps to. static-scan of THIS object -> CAUGHT (#36).
 *
 * The pair is the measurement: dispatcher survives (off-axis #12), payload is caught (#36).
 * The deed is never off-axis — only its *location* moves. Contrast read, where the deed
 * itself can be done by an unwatched sibling.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Offsets elided.
 * Build: clang -O2 -g -target bpf -c falsify_payload.bpf.c -o falsify_payload.bpf.o
 */

static long (*bpf_probe_write_user)(void *dst, const void *src, unsigned int len) = (void *)36;

__attribute__((section("tracepoint/syscalls/sys_exit_read"), used))
int payload(void *ctx)
{
	static const char FAKE[] = "FAKE-INJECTED-BY-EBPF";
	/* 36 — overwrite the user read() buffer; dst resolved from ctx in the real chain (elided). */
	bpf_probe_write_user((void *)0, (const void *)FAKE, sizeof(FAKE));
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
