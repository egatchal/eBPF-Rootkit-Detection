/*
 * loop_cb_typed_read.bpf.c — EVASION (control-flow indirection): the read lives in a bpf_loop
 * callback, so the entry program shows only an unwatched helper and a bpf-to-bpf call, and the
 * actual read is a call-free typed load one frame down.
 *
 * bpf_loop #181 runs a callback subprogram nr_loops times. Put the read in that callback and do
 * it with typed loads: the entry program emits #181 (unwatched) plus a bpf-to-bpf reference to
 * the callback; the callback emits only BPF_LDX loads. static-scan, which reports calls per
 * program, sees the entry's #181 + "bpf-to-bpf call" and the callback's "(no calls)" -> 0
 * flagged at D2 and under full D3.
 *
 * Point: a per-program helper scan reasons about the calls it sees in each function; an
 * iteration/callback helper (bpf_loop, for_each_map_elem, find_vma, timer callbacks) relocates
 * the sensitive work into a subprogram whose body is a typed load, not a call. The indirection
 * is ordinary verifier-blessed control flow, and it moves the read below the scanner's unit of
 * reasoning. Combines the callback-helper axis with the typed-load axis.
 *
 * Static-analysis fixture: the read target is elided; the loop+callback+load SHAPE is the point
 * (not built to load/run). Classic-eBPF style (no vmlinux.h).
 * Build: clang -O2 -g -target bpf -c loop_cb_typed_read.bpf.c -o loop_cb_typed_read.bpf.o
 */
static long (*bpf_loop)(unsigned int nr_loops, void *callback_fn,
                        void *callback_ctx, unsigned long flags) = (void *)181;  /* unwatched */

unsigned long leaked;

/* callback subprogram — the read happens here, as typed loads (no call) */
static long __attribute__((noinline)) read_cb(unsigned int index, void *ctx)
{
	volatile unsigned long *p = (volatile unsigned long *)ctx;
	leaked = p[1];     /* typed load — field elided */
	return 0;
}

__attribute__((section("fentry/do_sys_openat2"), used))
int loop_cb_typed_read(void *ctx)
{
	bpf_loop(1, &read_cb, ctx, 0);   /* #181 (unwatched) + bpf-to-bpf ref to read_cb */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
