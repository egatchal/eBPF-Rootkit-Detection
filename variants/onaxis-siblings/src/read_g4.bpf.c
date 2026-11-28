/* onaxis-siblings / read axis — EVADES leg (second sibling of read_k113).
 * SAME effect via the generic bpf_probe_read #4. #4 is flagged by D2 ONLY in a uprobe/uretprobe
 * context; at a tracepoint it is unwatched, and no D3 rule adds it. So this scans MISSED under
 * full D3. Chains the regress: add #116 to the watchlist and the attacker uses #4; add #4 and the
 * attacker drops to typed loads (zerocall_fexit, no call at all) — the read axis has infinitely
 * many routes, which is why on-axis widening cannot win. Offsets elided. */
static long (*bpf_probe_read)(void *dst, unsigned int size, const void *src) = (void *)4;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
char stolen[256];
extern char stage_map[];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int read_g4(void *ctx)
{
	bpf_probe_read(stolen, sizeof(stolen), (char *)ctx + 0 /*elided*/);  /* 4 — unwatched outside a uprobe */
	unsigned int k = 0;
	bpf_map_update_elem(stage_map, &k, stolen, 0);                        /* 2 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
