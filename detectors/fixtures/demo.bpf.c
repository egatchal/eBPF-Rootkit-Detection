/*
 * demo.bpf.c — minimal KNOWN-POSITIVE fixture for ebpfkit-monitor.
 *
 * It deliberately calls two "flagged" helpers so the detector has something to
 * catch, validating the whole pipeline end-to-end. It is NOT a rootkit: it does
 * nothing useful and is never loaded into a kernel — it exists only as an ELF
 * object for static analysis.
 *
 * Helpers are declared as pointers to their kernel helper IDs (classic eBPF
 * style), so no kernel headers / vmlinux.h are needed. IDs come from the kernel
 * UAPI enum bpf_func_id (mirrored in ../ebpfkit-monitor/pkg/model/const.go):
 *   bpf_probe_read_user   = 112  (BpfProbeReadUser)
 *   bpf_probe_write_user  =  36  (BpfProbeWriteUser)   <-- the headline flagged helper
 *
 * Build:  clang -O2 -target bpf -c demo.bpf.c -o demo.bpf.o
 */

static long (*bpf_probe_read_user)(void *dst, unsigned int size,
                                   const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_write_user)(void *dst, const void *src,
                                    unsigned int size) = (void *)36;

char scratch[64];

__attribute__((section("kprobe/demo_flagged"), used))
int demo_flagged(void *ctx)
{
	bpf_probe_read_user(scratch, sizeof(scratch), (void *)0);
	bpf_probe_write_user((void *)0, scratch, sizeof(scratch));
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
