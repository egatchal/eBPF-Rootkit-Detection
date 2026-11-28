/*
 * trace_ring_out.bpf.c — EVASION (output watchlist is a list, not a property): publish captured
 * data through a kernel output channel that D3's output-channel rule never enumerated.
 *
 * D3's output-channel rule flags the exports the known exfil fixtures use — perf #25, seq
 * #126/#127, ringbuf #130/#131/#132. That is an enumeration, so it covers exactly the ids on
 * it and nothing else. The debug trace ring is another way data leaves the kernel and is NOT on
 * the list:
 *   bpf_trace_printk #6     writes a formatted record to /sys/kernel/debug/tracing/trace_pipe,
 *                           which any reader with access to the trace ring can consume.
 * A program that moves its captured value out through #6 emits only #6 (plus an unwatched
 * #14 to source the value). static-scan flags nothing at D2, and D3:output — watching
 * {25,126,127,130,131,132} — does not include #6, so it stays MISSED under full D3.
 *
 * Point: an output-channel rule built by listing ids is only ever as complete as the list.
 * "Has an exfil channel" is a property; "calls #25/#126/#127/#130/#131/#132" is a finite set.
 * Widening the set to add #6 just moves the boundary — #177 (trace_vprintk), #165 (snprintf to
 * a reader-visible map), and map-backed channels sit just past it. This is the on-axis arms
 * race the README names, shown on the output leg.
 *
 * Static-analysis fixture: the captured value is abstract (a pid/tgid stand-in); the output
 * CALL is the point (not built to load/run). Classic-eBPF style (no vmlinux.h).
 * Build: clang -O2 -g -target bpf -c trace_ring_out.bpf.c -o trace_ring_out.bpf.o
 */
static long (*bpf_get_current_pid_tgid)(void) = (void *)14;                  /* unwatched source */
static long (*bpf_trace_printk)(const char *fmt, unsigned int fmt_size, ...) = (void *)6; /* unwatched output */

char fmt[] = "%lu\n";

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int trace_ring_out(void *ctx)
{
	unsigned long captured = bpf_get_current_pid_tgid();   /* #14 — stands in for recovered data */
	/* move it out through the trace ring — a channel D3:output does not enumerate */
	bpf_trace_printk(fmt, sizeof(fmt), captured);          /* #6 — reader tails trace_pipe */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
