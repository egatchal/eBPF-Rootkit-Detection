/*
 * read_user_trace.bpf.c — BENIGN observability tracer.
 *
 * Legitimate use of bpf_probe_read_user / bpf_probe_read_user_str: an openat()
 * tracer that reads the user-supplied pathname so it can LOG which files are
 * opened — exactly what bpftrace / BCC opensnoop do every day. It only reads
 * (never writes), reads an argument the caller already passed to the kernel,
 * and hides nothing.
 *
 * Yet its bytecode calls bpf_probe_read_user[_str] — helpers a helper-based
 * detector would query for "reads another process's memory." So the detector
 * may FLAG it (false positive), unable to tell logging from exfiltration.
 *
 * Classic-eBPF style; no vmlinux.h. IDs from UAPI enum bpf_func_id:
 *   bpf_probe_read_user     = 112  (BpfProbeReadUser)
 *   bpf_probe_read_user_str = 114  (BpfProbeReadUserStr)
 *
 * Build:  clang -O2 -g -target bpf -c read_user_trace.bpf.c -o read_user_trace.bpf.o
 */

static long (*bpf_probe_read_user)(void *dst, unsigned int size,
                                   const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_user_str)(void *dst, unsigned int size,
                                       const void *unsafe_ptr) = (void *)114;

char path[256];
char hdr[16];

/*
 * At openat() entry, copy the user pathname into a buffer for logging. A real
 * loader passes the user pointer in via ctx; here (static-analysis fixture) the
 * calls are what matter.
 */
__attribute__((section("kprobe/do_sys_openat2"), used))
int trace_openat(void *ctx)
{
	bpf_probe_read_user_str(path, sizeof(path), (void *)0);
	bpf_probe_read_user(hdr, sizeof(hdr), (void *)0);
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
