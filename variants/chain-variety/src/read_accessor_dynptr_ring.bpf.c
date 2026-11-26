/*
 * read_accessor_dynptr_ring.bpf.c — BEHAVIOR: observe (read + exfil). Multi-step, no #113.
 *   bpf_get_current_pid_tgid #14   target: pid
 *   bpf_get_current_uid_gid  #15   target: creds
 *   bpf_get_current_comm     #16   target: process name
 *   bpf_dynptr_from_mem [kfunc]    wrap a region in a dynptr (no helper id)
 *   bpf_dynptr_read     [kfunc]    copy bytes out of it (no helper id)
 *   bpf_ringbuf_reserve #131       reserve an output record
 *   bpf_ringbuf_submit  #132       publish it to userspace
 * Identity via accessors, read via dynptr kfuncs, exfil via ringbuf — seven hops, no #113, and
 * nothing on the watched set (static-scan models no exfil helpers). Scans missed.
 * Classic-eBPF style; dynptr kfuncs via inline .ksyms externs.
 * Build: clang -O2 -g -target bpf -c read_accessor_dynptr_ring.bpf.c -o read_accessor_dynptr_ring.bpf.o
 */
extern int bpf_dynptr_from_mem(void *data, unsigned int size, unsigned long long flags,
                               void *ptr) __attribute__((section(".ksyms")));
extern int bpf_dynptr_read(void *dst, unsigned int len, const void *src,
                           unsigned int offset, unsigned long long flags)
                           __attribute__((section(".ksyms")));

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static unsigned long long (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static void *(*bpf_ringbuf_reserve)(void *rb, unsigned long size, unsigned long flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, unsigned long flags) = (void *)132;

char comm[16], region[64], out[64], dptr[16], rb[4096];
unsigned long long pid, ids;

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int read_accessor_dynptr_ring(void *ctx)
{
	pid = bpf_get_current_pid_tgid();                 /* 14  — target */
	ids = bpf_get_current_uid_gid();                 /* 15  — target */
	bpf_get_current_comm(comm, sizeof(comm));        /* 16  — target */
	bpf_dynptr_from_mem(region, sizeof(region), 0, dptr); /* kfunc — wrap */
	bpf_dynptr_read(out, sizeof(out), dptr, 0, 0);   /* kfunc — read out */
	void *rec = bpf_ringbuf_reserve(rb, sizeof(out), 0); /* 131 — reserve */
	if (rec)
		bpf_ringbuf_submit(rec, 0);              /* 132 — exfil */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
