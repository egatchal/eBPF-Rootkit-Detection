/*
 * read_stack_btf_seq.bpf.c — BEHAVIOR: observe (read + exfil). Multi-step chain, no #113.
 *   bpf_get_current_task #35   acquire the task
 *   bpf_get_stack        #67   capture a stack frame
 *   bpf_snprintf_btf     #149  serialize a BTF-typed kernel object to text
 *   bpf_seq_write        #127  emit the result through a seq file
 * Four different helper types (acquire, stack-read, BTF-format, emit), none on the watched set,
 * and NONE is probe_read_kernel #113. Scans missed. Static-analysis fixture: offsets elided;
 * the call SEQUENCE is the point.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/caught —
 * the D3 catch is the output channel #127, not any read):
 *   #35, #67, #149, #127 — same four calls, same order.
 * Section preserved EXACTLY: iter/task.
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the iter ctx is typed
 * as the raw bpf_iter__task layout (meta + task + pos — the snapshot carries the
 * opaque struct plus the kern-side task/pos fields).
 *
 * RECORDED FINDING (driver gap, measured in-guest): the deed-driver's manifest attach
 * table has no iter attach type (isolated-vm/deed/manifest.schema.json enum: kprobe,
 * kretprobe, tracepoint, raw_tp, fentry, fexit, lsm, tc — deed-driver.c's attach_table[]
 * is where a later task extends it). An iter/task program cannot be attached by the
 * committed driver, so this fixture's deed cannot be driven on the stock harness: the
 * deed boot records DEED_DRIVER_ERROR (manifest rejected: unknown attach type "iter").
 * The object still builds and the verdicts stay comparable — the recorded error row is
 * the finding. (bpf_iter_task seq-file delegation also cannot run under popen-driven
 * manifests at all; the seq output channel is inherently a read(2) from user space.)
 *
 * DEED (manifest isolated-vm/deed/manifests/read-call-stacks/read_stack_btf_seq.manifest.json):
 * trigger — none can be driven (see recorded finding); the manifest records the gap and
 * the boot rejects it at validation, before any load or trigger.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c read_stack_btf_seq.bpf.c -o read_stack_btf_seq.bpf.o
 */
#include "vmlinux-local.h"

static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_get_stack)(void *ctx, void *buf, unsigned int size,
                             unsigned long flags) = (void *)67;
static long (*bpf_snprintf_btf)(char *str, unsigned int str_sz, void *ptr,
                                unsigned int btf_ptr_sz, unsigned long long flags) = (void *)149;
static long (*bpf_seq_write)(void *seq, const void *data, unsigned int len) = (void *)127;

char frame[256], dump[256];

/* iter/task ctx: raw bpf_iter__task layout (meta, then the kern-side task + pos) */
struct bpf_iter_task_ctx {
	struct bpf_iter_meta meta;
	struct task_struct *task;
	u64 pos;
};

__attribute__((section("iter/task"), used))
int read_stack_btf_seq(void *ctx)
{
	struct bpf_iter_task_ctx *c = ctx;
	unsigned long task = (unsigned long)bpf_get_current_task(); /* 35  — acquire */
	bpf_get_stack(ctx, frame, sizeof(frame), 0);               /* 67  — capture frame */
	bpf_snprintf_btf(dump, sizeof(dump), (void *)task,         /* 149 — struct->text */
	                 sizeof(task), 0);
	bpf_seq_write(ctx, dump, sizeof(dump));                    /* 127 — emit via seq */
	(void)c;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
