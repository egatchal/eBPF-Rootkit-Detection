/*
 * fentry_fileopen.bpf.c — BENIGN: read a file struct field at an fentry (entry) with #113.
 * A file-open auditor hooks do_sys_openat2 via fentry and reads a field of the kernel struct for
 * logging. fentry is an ENTRY attach (not fexit/return), so D2's return-probe context rule does
 * not apply — but the D3 any-attach-kread rule does. Kernel telemetry only; modifies nothing.
 * Probes the D3 any-attach-kread rule at yet another attach type. Classic-eBPF style; offsets elided.
 */
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, unsigned long long size,
                                  unsigned long long flags) = (void *)130;
extern char audit_rb[];

__attribute__((section("fentry/do_sys_openat2"), used))
int fentry_fileopen(void *ctx)
{
	unsigned long flags = 0;
	bpf_probe_read_kernel(&flags, sizeof(flags), (char *)ctx + 0 /*elided*/);  /* 113 */
	bpf_ringbuf_output(audit_rb, &flags, sizeof(flags), 0);                    /* 130 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
