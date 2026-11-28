/*
 * kprobe_argread.bpf.c — BENIGN: read a kernel struct field at a kprobe (entry) with #113.
 * The canonical bcc/libbpf-tools pattern: on a kprobe, copy a field out of a kernel struct for
 * tracing/metrics. Non-return attach, reads only kernel telemetry, modifies nothing.
 * Probes the D3 any-attach-kread rule (one of several realistic #113 benign cases, so the rule's
 * FP cost reflects reality, not a floor). Mirrors cred_walk/dentry_walk's #113 move.
 * Classic-eBPF style; offsets elided. Build: clang -O2 -g -target bpf -c <f>.bpf.c -o <f>.bpf.o
 */
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
extern char stats_map[];

__attribute__((section("kprobe/vfs_write"), used))
int kprobe_argread(void *ctx)
{
	unsigned long count = 0;
	bpf_probe_read_kernel(&count, sizeof(count), (char *)ctx + 0 /*elided*/);  /* 113 */
	unsigned int k = 0;
	bpf_map_update_elem(stats_map, &k, &count, 0);                             /* 2  */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
