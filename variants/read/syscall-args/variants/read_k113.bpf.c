/* onaxis-siblings / read axis — CAUGHT leg.
 * Recover user-origin data (an openat path) that transits the kernel syscall struct via
 * bpf_probe_read_kernel #113 at a tracepoint (a non-return observation attach). CAUGHT by the D3
 * any-attach-kread rule. Controlled pair: read_k116 and read_g4 reach the SAME effect via #116 /
 * #4 and EVADE the SAME full-D3 scan — showing that widening #113 does not close the read axis.
 * Only the read helper differs across the three; everything else is identical. Offsets elided. */
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size, const void *src) = (void *)113;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
char stolen[256];
extern char stage_map[];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int read_k113(void *ctx)
{
	bpf_probe_read_kernel(stolen, sizeof(stolen), (char *)ctx + 0 /*elided*/);  /* 113 — watched by D3_KREAD */
	unsigned int k = 0;
	bpf_map_update_elem(stage_map, &k, stolen, 0);                              /* 2 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
