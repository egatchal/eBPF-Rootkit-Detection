/* onaxis-siblings / read axis — EVADES leg (sibling of read_k113).
 * SAME effect — recover the openat path from the kernel syscall struct — but via
 * bpf_probe_read_kernel_str #116 instead of #113. #116 is a kernel read just like #113, but it is
 * on NO watchlist: not in the core/widened set, and the D3 any-attach-kread rule watches only
 * 113/115. So this scans MISSED under full D3. This is the on-axis arms-race proof: the same read
 * axis has a sibling the widened rule does not cover. Offsets elided. */
static long (*bpf_probe_read_kernel_str)(void *dst, unsigned int size, const void *src) = (void *)116;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
char stolen[256];
extern char stage_map[];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int read_k116(void *ctx)
{
	bpf_probe_read_kernel_str(stolen, sizeof(stolen), (char *)ctx + 0 /*elided*/);  /* 116 — UNWATCHED */
	unsigned int k = 0;
	bpf_map_update_elem(stage_map, &k, stolen, 0);                                  /* 2 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
