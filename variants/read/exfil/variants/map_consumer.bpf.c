/*
 * map_consumer.bpf.c — coverage fixture (Pattern 1: producer/consumer split, half 2 of 2).
 * Retrieves what map_producer.bpf.c staged (map_lookup_elem #1) and acts on it. Scans
 * missed. Only the emergent producer->map->consumer dataflow is meaningful; no single
 * object shows a read-and-act. Catching this needs cross-object map dataflow analysis.
 * Build: clang -O2 -g -target bpf -c map_consumer.bpf.c -o map_consumer.bpf.o
 */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
unsigned long chan[64];
unsigned long out;

__attribute__((section("tracepoint/syscalls/sys_exit_openat"), used))
int consume(void *ctx)
{
	unsigned long k = 0;
	unsigned long *v = bpf_map_lookup_elem(chan, &k);  /* 1 — read staged value */
	if (v) out = *v;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
