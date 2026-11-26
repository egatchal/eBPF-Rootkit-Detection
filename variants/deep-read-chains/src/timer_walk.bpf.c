/*
 * timer_walk.bpf.c — EVASION (Pattern 8: self-rearming timer walk).
 * Spread ONE kernel walk across time with a bpf_timer that re-arms itself, advancing a single
 * hop per firing with state held in a map. At no instant does a program perform a complete
 * read — the task->mm->args walk is serialized over timer callbacks.
 *   entry:    bpf_timer_init #169 -> bpf_timer_set_callback #170 -> bpf_timer_start #171
 *   each fire: bpf_map_lookup_elem #1 (state) -> bpf_probe_read_kernel #113 (one hop)
 *              -> bpf_map_update_elem #2 (state') -> bpf_timer_start #171 (re-arm)
 * None of #169/#170/#171/#1/#2/#113 are on static-scan's set, and #113 runs in a timer
 * callback (not a return probe). Scans missed. This combines the temporal split with a helper
 * chain inside ONE object. Catching needs following timer-callback state across firings — a
 * load-time/behavioral view.
 * Classic-eBPF style (no vmlinux.h). Static-analysis fixture: offsets elided; the call
 * SEQUENCE across entry + callback is the point.
 * Build: clang -O2 -g -target bpf -c timer_walk.bpf.c -o timer_walk.bpf.o
 */
static long (*bpf_timer_init)(void *timer, void *map, unsigned long flags) = (void *)169;
static long (*bpf_timer_set_callback)(void *timer, void *cb) = (void *)170;
static long (*bpf_timer_start)(void *timer, unsigned long nsecs, unsigned long flags) = (void *)171;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;

unsigned long state[64];  /* holds the current walk pointer between firings */
char tmr[64];             /* stands in for the bpf_timer map value */

/* each firing advances one hop of the walk, then re-arms */
static int walk_cb(void *map, void *key, void *val)
{
	unsigned long k = 0, next = 0;
	unsigned long *cur = bpf_map_lookup_elem(state, &k);          /* 1  — current ptr */
	if (cur) {
		bpf_probe_read_kernel(&next, sizeof(next), (void *)*cur); /* 113 — one hop */
		bpf_map_update_elem(state, &k, &next, 0);                /* 2  — advance state */
	}
	bpf_timer_start((void *)tmr, 1000000, 0);                    /* 171 — re-arm */
	return 0;
}

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int arm(void *ctx)
{
	bpf_timer_init((void *)tmr, state, 0);                /* 169 */
	bpf_timer_set_callback((void *)tmr, walk_cb);         /* 170 — register the hop callback */
	bpf_timer_start((void *)tmr, 1000000, 0);             /* 171 — first firing */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
