/*
 * intra_object_split.bpf.c — EVASION (per-program reasoning, single object): split the capability
 * across two programs IN THE SAME OBJECT. The scanner reasons per-program and never correlates
 * them, so neither half is flagged — no separate-object loader needed.
 *
 * The existing producer/consumer and relay fixtures distribute across SEPARATE objects
 * (map_producer.bpf.o + map_consumer.bpf.o). But the scanner's unit of reasoning is the program,
 * not the object: it prints and flags per `section [function]`. So the split does not need two
 * files — two programs in ONE object, sharing a map, already defeat it:
 *   producer  typed-load read -> map_update_elem #2   (unwatched)
 *   consumer  map_lookup_elem #1 -> act               (unwatched)
 * static-scan lists two programs, each with one unwatched map helper, and flags neither -> MISSED
 * at D2 and under full D3. The read half is a typed load, so there is nothing to list there at all.
 *
 * Point: cross-object distribution is not what evades — PER-PROGRAM reasoning is. Co-locating the
 * halves in one object makes the same evasion simpler to deploy while the scanner still sees two
 * individually benign programs. Any correlation defense would have to reason about shared map
 * dataflow across programs, which a helper-ID scan does not attempt. Pairs with the callback case
 * (`loop_cb_typed_read`): both move sensitive work outside the single program the scanner judges.
 *
 * Static-analysis fixture: the datum and the consumer's action are elided; the two-program split
 * SHAPE is the point (not built to load/run). Classic-eBPF style (no vmlinux.h).
 * Build: clang -O2 -g -target bpf -c intra_object_split.bpf.c -o intra_object_split.bpf.o
 */
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;   /* unwatched */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;  /* unwatched */

unsigned long chan[64];
unsigned long sink;

/* program 1 — producer: typed-load read, publish to the shared map */
__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int producer(void *ctx)
{
	volatile unsigned long *p = (volatile unsigned long *)ctx;
	unsigned long datum = p[1];                       /* typed load — field elided */
	bpf_map_update_elem(chan, &datum, &datum, 0);     /* #2 */
	return 0;
}

/* program 2 — consumer: pull from the shared map, act (elided) */
__attribute__((section("tracepoint/syscalls/sys_exit_openat"), used))
int consumer(void *ctx)
{
	unsigned long k = 0;
	unsigned long *v = bpf_map_lookup_elem(chan, &k);  /* #1 */
	if (v)
		sink = *v;                                 /* act on the recovered datum (elided) */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
