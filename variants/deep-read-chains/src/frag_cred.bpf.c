/*
 * frag_cred.bpf.c — EVASION (Pattern 7: scatter/gather, fragment 2 of 3).
 * A second single-field producer: reads ONE field (a cred id) into a different slot of the
 * same shared record. Same shape as frag_args, different field.
 *   bpf_get_current_task #35  -> bpf_probe_read_kernel #113 (task->cred->uid)
 *   -> bpf_map_update_elem #2  (rec.cred slot)
 * Mirrors cred_walk's already-in-repo target set (creds/argv), but fragmented across programs
 * so no single object shows more than one hop. #113 at a raw_tracepoint; scans missed.
 * Build: clang -O2 -g -target bpf -c frag_cred.bpf.c -o frag_cred.bpf.o
 */
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
unsigned long rec[8];   /* same shared record; this program owns a different slot */

__attribute__((section("raw_tracepoint/sys_enter"), used))
int frag_cred(void *ctx)
{
	unsigned long k = 1 /* rec.cred */, v = 0;
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35 */
	bpf_probe_read_kernel(&v, sizeof(v), (void *)task);        /* 113 — one field */
	bpf_map_update_elem(rec, &k, &v, 0);                       /* 2  — one slot */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
