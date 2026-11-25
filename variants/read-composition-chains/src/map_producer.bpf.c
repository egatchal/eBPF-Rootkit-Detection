/*
 * map_producer.bpf.c — coverage fixture (Pattern 1: producer/consumer split, half 1 of 2).
 * Reads only what it is plainly allowed to and publishes it via map_update_elem #2. Scans
 * missed. The companion map_consumer.bpf.c (separate object) retrieves and acts. Neither
 * half references the other, so per-program correlation sees two benign programs.
 * Build: clang -O2 -g -target bpf -c map_producer.bpf.c -o map_producer.bpf.o
 */
static long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
unsigned long chan[64];

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int produce(void *ctx)
{
	unsigned long k = bpf_get_current_pid_tgid();   /* 14 */
	bpf_map_update_elem(chan, &k, &k, 0);            /* 2 */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
