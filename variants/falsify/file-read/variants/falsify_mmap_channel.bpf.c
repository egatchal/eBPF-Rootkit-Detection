/*
 * falsify_mmap_channel.bpf.c — off-axis parity probe for the FALSIFY goal (channel substitution).
 *
 * The one genuine off-axis falsify that needs NO watched helper: instead of overwriting the
 * victim's read() buffer (#36), stage attacker-chosen bytes into a BPF array map via
 * bpf_map_update_elem (#2, unwatched). A cooperating/duped userspace reads the mmap'd map
 * channel INSTEAD of the real file. static-scan -> missed (survives full D3).
 *
 * The catch, and why this is a RESULT not just an evasion: this cannot falsify an *arbitrary
 * existing* read the way #36 can. It only works if the target consumes the map channel. So the
 * falsify chokepoint (#36) holds for the general case; the off-axis exit exists only under a
 * strictly weaker threat model (victim must read the attacker's channel). Reads have no such
 * caveat — a sibling read helper observes the same data unconditionally.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Offsets/map-fd elided.
 * Build: clang -O2 -g -target bpf -c falsify_mmap_channel.bpf.c -o falsify_mmap_channel.bpf.o
 */

static long (*bpf_map_update_elem)(void *map, const void *key, const void *val, unsigned long flags) = (void *)2;

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int stage(void *ctx)
{
	static const char FAKE[] = "FAKE-INJECTED-BY-EBPF";
	unsigned int key = 0;
	/* 2 — publish attacker bytes into an mmap-exposed array map; userspace reads it, not the file. */
	bpf_map_update_elem((void *)0, &key, (const void *)FAKE, 0);
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
