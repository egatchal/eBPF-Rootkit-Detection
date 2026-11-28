/*
 * tailcall_payload.bpf.c — detector-coverage fixture (companion to tailcall_dispatch).
 *
 * The program the dispatcher tail-calls into, loaded as a separate object and installed
 * into the prog-array at runtime. Scanned on its own it is CAUGHT (#112). The point of the
 * pair: a per-object scan of the attached dispatcher never reaches this object, so the
 * read stays hidden unless the scanner follows the prog-array wiring.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id.
 * Build: clang -O2 -g -target bpf -c tailcall_payload.bpf.c -o tailcall_payload.bpf.o
 */

static long (*bpf_probe_read_user)(void *dst, unsigned int size,
                                   const void *unsafe_ptr) = (void *)112;

char buf[256];

__attribute__((section("kprobe/do_sys_openat2"), used))
int payload(void *ctx)
{
	bpf_probe_read_user(buf, sizeof(buf), (void *)0);  /* 112 — caught when scanned alone */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
