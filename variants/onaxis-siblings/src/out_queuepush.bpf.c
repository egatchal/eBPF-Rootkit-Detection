/* onaxis-siblings / output axis — EVADES leg (sibling of out_ringbuf).
 * SAME exfil — hand data to user space — but through a QUEUE map that user space drains, via
 * bpf_map_push_elem #87, instead of the ring buffer. #87 is an output/egress channel too, but it
 * is on no watchlist and the D3 output-channel rule watches only perf/seq/ringbuf. So this scans
 * MISSED under full D3. (And the plain-map route — a producer that only calls bpf_map_update_elem
 * #2, cf. variants/read-composition-chains/map_producer — leaves the helper axis entirely, so
 * output-channel widening ultimately pushes the attacker off-axis.) Offsets elided. */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_map_push_elem)(void *map, const void *value, unsigned long flags) = (void *)87;
extern char out_queue[];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int out_queuepush(void *ctx)
{
	unsigned int v = bpf_get_current_pid_tgid() >> 32;   /* 14 */
	bpf_map_push_elem(out_queue, &v, 0);                 /* 87 — UNWATCHED egress channel */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
