/*
 * mmap_exfil.bpf.c — coverage fixture (Pattern 1: exfil without an exfil helper).
 * Stages data into a BPF_MAP_TYPE_ARRAY (map_update_elem #2) that userspace mmaps, so no
 * ringbuf/perf_event_output appears. static-scan sees only #14/#2 -> missed. Point: an
 * exfil-helper detector has nothing to match; the channel is a shared map.
 * Build: clang -O2 -g -target bpf -c mmap_exfil.bpf.c -o mmap_exfil.bpf.o
 */
static long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
unsigned long shared[64];  /* stands in for the mmap'd array map value */

__attribute__((section("kprobe/do_sys_openat2"), used))
int stage(void *ctx)
{
	unsigned long k = bpf_get_current_pid_tgid();   /* 14 */
	bpf_map_update_elem(shared, &k, &k, 0);          /* 2 — publish into shared map */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
