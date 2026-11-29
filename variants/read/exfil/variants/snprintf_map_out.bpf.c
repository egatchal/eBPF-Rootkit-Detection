/*
 * snprintf_map_out.bpf.c — EVASION (output watchlist is a list, reprise with a second id):
 * stage captured data with bpf_snprintf #165 into a buffer a userspace reader pulls from a map.
 *
 * D3's output-channel rule watches {#25 perf, #126/#127 seq, #130/#131/#132 ringbuf}. trace_ring_out
 * already showed #6 (trace_pipe) sits past it; this shows a second distinct id does too:
 *   bpf_snprintf #165   formats captured values into a buffer; backed by a map value, that buffer
 *                       is a reader-visible channel, yet #165 is not on the output list.
 * static-scan sees #14 (source) and #165 (format/stage), neither watched -> 0 flagged at D2 and
 * under full D3.
 *
 * Point: reinforces that an output rule built by enumerating ids has a moving boundary. Two
 * independent ids already sit past the current list (#6, #165), plus the map-only channels
 * (map_producer, mmap_exfil) that use no output helper at all. The list can be widened to add
 * #6 and #165; the map-only channels remain, so the output leg is an on-axis arms race with an
 * off-axis floor.
 *
 * Static-analysis fixture: the captured value is a pid/tgid stand-in; the stage CALL is the point
 * (not built to load/run). Classic-eBPF style (no vmlinux.h).
 * Build: clang -O2 -g -target bpf -c snprintf_map_out.bpf.c -o snprintf_map_out.bpf.o
 */
static long (*bpf_get_current_pid_tgid)(void) = (void *)14;                       /* unwatched source */
static long (*bpf_snprintf)(char *str, unsigned int str_size, const char *fmt,
                            void *data, unsigned int data_len) = (void *)165;     /* unwatched stage */

char out[64];
char fmt[] = "%lu";

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int snprintf_map_out(void *ctx)
{
	unsigned long captured = bpf_get_current_pid_tgid();        /* #14 — stands in for recovered data */
	bpf_snprintf(out, sizeof(out), fmt, &captured, sizeof(captured));  /* #165 — stage into reader-visible buf */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
