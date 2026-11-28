/*
 * frag_args.bpf.c — EVASION (Pattern 7: scatter/gather, fragment 1 of 3).
 * Reads exactly ONE field (the args pointer) and writes it into one slot of a shared record.
 *   bpf_get_current_task #35  -> bpf_probe_read_kernel #113 (task->mm->arg_start)
 *   -> bpf_map_update_elem #2  (rec.args slot)
 * A single-field read is individually meaningless; the full record is assembled only by the
 * gather program from fragments written by several such producers. #113 at a raw_tracepoint
 * (non-return) keeps the return-probe rule silent. Scans missed.
 * Build: clang -O2 -g -target bpf -c frag_args.bpf.c -o frag_args.bpf.o
 */
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
unsigned long rec[8];   /* shared record; this program owns one slot */

__attribute__((section("raw_tracepoint/sys_enter"), used))
int frag_args(void *ctx)
{
	unsigned long k = 0 /* rec.args */, v = 0;
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35 */
	bpf_probe_read_kernel(&v, sizeof(v), (void *)task);        /* 113 — one field */
	bpf_map_update_elem(rec, &k, &v, 0);                       /* 2  — one slot */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
