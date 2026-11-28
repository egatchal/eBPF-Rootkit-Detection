/*
 * tracepoint_metrics.bpf.c — BENIGN per-event metrics that reads a KERNEL field.
 *
 * Legitimate use: at a tracepoint, read a field out of the kernel event/context with
 * bpf_probe_read_kernel #113 to attribute a metric (here: account an I/O event by size). This
 * is ordinary observability — bcc/libbpf-tools read kernel structures this way constantly. It
 * reads only kernel telemetry, touches no user memory, modifies nothing.
 *
 * Why it belongs in the benign suite: it performs a kernel read (#113) at a NON-return attach
 * (a tracepoint), which is precisely the move the malicious read walks use
 * (`variants/read-composition-chains/cred_walk`, `variants/deep-read-chains/dentry_walk`) to
 * recover user-origin data without a watched read helper. Same instruction, benign intent.
 *
 * Measurement role: static-scan D2 does NOT flag it — its context rule only flags #113/#115 in a
 * kretprobe/fexit *return* probe, not at a tracepoint — so 0 FP today. The proposed Stage-3
 * **any-attach kernel-read heuristic** ("flag #113/#115 at any observation attach") WOULD flag
 * it. This is that heuristic's false-positive probe, and the reason the result files call it
 * "FP-sensitive": kernel reads are ubiquitous in benign tracing.
 *
 * Classic-eBPF style; no vmlinux.h. Kernel source pointer/offset elided (static fixture).
 * Build: clang -O2 -g -target bpf -c tracepoint_metrics.bpf.c -o tracepoint_metrics.bpf.o
 */
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;

extern char counters_map[];   /* loader-provided; layout elided */

__attribute__((section("tracepoint/block/block_rq_complete"), used))
int tracepoint_metrics(void *ctx)
{
	unsigned int nr_bytes = 0;
	/* read the event's byte count out of the kernel tracepoint record (offset elided) */
	bpf_probe_read_kernel(&nr_bytes, sizeof(nr_bytes), (char *)ctx + 0 /*elided*/);  /* 113 */
	unsigned int key = 0;
	bpf_map_update_elem(counters_map, &key, &nr_bytes, 0);                           /* 2  */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
