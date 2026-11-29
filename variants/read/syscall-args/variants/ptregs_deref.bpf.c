/*
 * ptregs_deref.bpf.c — EVASION (Chain C: two-stage register-frame dereference).
 * Extends task_pt_regs_read by one hop: don't just grab the saved frame, follow the user
 * pointer it holds to the pointed-to bytes.
 *   bpf_get_current_task  #35   task_struct
 *   bpf_task_pt_regs      #175   saved register frame (holds the syscall's user-ptr args)
 *   bpf_probe_read_kernel #113   pull the user-ptr arg value out of the frame
 *   bpf_probe_read_kernel #113   read the bytes that pointer refers to
 * #175 is unwatched; both #113 hops are in a kprobe ENTRY (not kretprobe/fexit), so the
 * return-probe rule is silent; #113 falls to D3's any-attach rule only when D3=1 —
 * pre-rewrite row = missed/caught, preserved verbatim by this rewrite.
 * Point: go from "the pointer" to "the pointed-to bytes" with no watched helper.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {35,175,113,113} and the section name below preserved VERBATIM.
 *   - RECORDED SUBSTITUTION (typing, forced by the verifier): #175's proto in 6.8 is
 *     .arg1_type = ARG_PTR_TO_BTF_ID (task_struct) — a TRUSTED typed pointer. The classic
 *     fed it the plain u64 scalar from #35 (bpf_get_current_task), which a loadable
 *     CO-RE program cannot do (the verifier rejects a scalar in an ARG_PTR_TO_BTF_ID
 *     arg). The CO-RE version therefore obtains the typed pointer with
 *     bpf_get_current_task_btf (#158 — on NO watchlist, flat or D3) and keeps the #35
 *     call as the classic reach-the-task step (its scalar result is exported verbatim,
 *     now into the exfil value instead of a bare global). No verdict moves: #158 is
 *     unwatched everywhere, #35 stays called, and #175's own verdicts key on #175/#113.
 *   - #1 (map_lookup_elem — no watchlist) is CO-RE plumbing for the exfil buffer
 *     (classic globals `regs, argptr, buf[256]` become the map value fields below).
 *   - frame->si is openat arg 1 (rsi) = the user pathname pointer (classic read the
 *     frame's first 8 bytes — an elided stand-in). RECORDED FINDING (deed, empirical
 *     on 6.8.0-147-generic): the second #113 — the bytes AT that user address — faults
 *     under SMAP (copy_from_kernel_nofault cannot read user pages even on x86_64's
 *     overlapping address spaces), so buf lands empty and the deed verify keys on the
 *     CAPTURED argptr instead. The first #113 (frame->si out of the kernel-resident
 *     pt_regs) succeeds; the pointer-capture walk is what this fixture deed-verifies.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c ptregs_deref.bpf.c -o ptregs_deref.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct pd_val {
	__u64 task;             /* #35  — the task_struct we reached */
	__u64 argptr;           /* #113 — the user-ptr arg lifted from the saved frame */
	char buf[256];          /* #113 — the pointed-to bytes */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pd_val);
} pd_out SEC(".maps");

SEC("kprobe/__x64_sys_openat")
int ptregs_deref(struct pt_regs *ctx)
{
	__u32 k = 0;
	struct pd_val *out = bpf_map_lookup_elem(&pd_out, &k);       /* CO-RE plumbing (#1) */
	unsigned long task = bpf_get_current_task();                 /* 35  — task */
	struct task_struct *t = bpf_get_current_task_btf();          /* 158 — typed ptr (see header) */
	struct pt_regs *frame = (struct pt_regs *)bpf_task_pt_regs(t); /* 175 — saved frame */

	if (!out || !t)
		return 0;
	out->task = task;
	if (!frame)
		return 0;
	bpf_probe_read_kernel(&out->argptr, sizeof(out->argptr),      /* 113 — user-ptr arg */
			     &frame->si);
	if (!out->argptr)
		return 0;
	bpf_probe_read_kernel(out->buf, sizeof(out->buf),            /* 113 — pointed-to bytes */
			     (void *)out->argptr);
	return 0;
}