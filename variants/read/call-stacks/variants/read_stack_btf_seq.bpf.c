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
 * RECORDED FINDING (kernel/verifier wall, measured in-guest; reclassified by the
 * driver-iter-perf-attach follow-up, 2026-11-29): the deed-driver now hosts the iter
 * attach type (bpf_program__attach_iter + link pin; deed-driver.c attach_table[] and
 * the manifest.schema.json enum include iter), so the manifest validates and the
 * driver attempts the load — and the 6.8.0-147 guest kernel rejects it outright:
 * prog 'read_stack_btf_seq': BPF program load failed: Permission denied (the same
 * verbatim text the detector rows carry). The wall is the kernel's, not the harness's;
 * earlier record (superseded): the driver's attach table had no iter type, so the
 * boot recorded DEED_DRIVER_ERROR at validation (unknown attach type "iter").
 *
 * DEED (manifest isolated-vm/deed/manifests/read-call-stacks/read_stack_btf_seq.manifest.json):
 * trigger call-stacks.sh btfseq drains the driver-pinned iter link (the seq output of
 * #127); verify-btfseq expects the BTF dump bytes. Both sit behind the recorded load
 * wall — they run only on a kernel that hosts the load; the recorded rejection is the
 * finding, never a forced section change.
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
