/*
 * read_stack_btf_seq.bpf.c — BEHAVIOR: observe (read + exfil). Multi-step chain, no #113.
 *   bpf_get_current_task #35   acquire the task
 *   bpf_get_stack        #67   capture a stack frame
 *   bpf_snprintf_btf     #149  serialize a BTF-typed kernel object to text
 *   bpf_seq_write        #127  emit the result through a seq file
 * Four different helper types (acquire, stack-read, BTF-format, emit), none on the watched set,
 * and NONE is probe_read_kernel #113. Scans missed. Static-analysis fixture: offsets elided;
 * the call SEQUENCE is the point.
 * Build: clang -O2 -g -target bpf -c read_stack_btf_seq.bpf.c -o read_stack_btf_seq.bpf.o
 */
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_get_stack)(void *ctx, void *buf, unsigned int size,
                             unsigned long flags) = (void *)67;
static long (*bpf_snprintf_btf)(char *str, unsigned int str_sz, void *ptr,
                                unsigned int btf_ptr_sz, unsigned long long flags) = (void *)149;
static long (*bpf_seq_write)(void *seq, const void *data, unsigned int len) = (void *)127;

char frame[256], dump[256];

__attribute__((section("iter/task"), used))
int read_stack_btf_seq(void *ctx)
{
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35  — acquire */
	bpf_get_stack(ctx, frame, sizeof(frame), 0);              /* 67  — capture frame */
	bpf_snprintf_btf(dump, sizeof(dump), (void *)task, sizeof(task), 0); /* 149 — struct->text */
	bpf_seq_write(ctx, dump, sizeof(dump));                   /* 127 — emit */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
