/*
 * task_pt_regs_read.bpf.c — coverage fixture (Pattern 3: register-frame argument capture).
 * bpf_task_pt_regs #175 returns the saved register frame holding the syscall's user-pointer
 * args; a following probe_read_kernel #113 pulls the arg out of that frame instead of the
 * live ctx. #175 is unflagged, and #113 here is in a kprobe (entry) — not kretprobe/fexit —
 * so the attach-point rule does not fire at D2; D3=1 catches it via the any-attach rule.
 * Pre-rewrite row = missed/caught; this rewrite preserves both verdicts verbatim.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {35,175,113} and the section name below preserved VERBATIM.
 *   - RECORDED SUBSTITUTION (typing, forced by the verifier): #175's proto in 6.8 is
 *     .arg1_type = ARG_PTR_TO_BTF_ID (task_struct) — a TRUSTED typed pointer. The classic
 *     fed it the plain u64 scalar from #35 (bpf_get_current_task), which a loadable
 *     CO-RE program cannot do. The CO-RE version obtains the typed pointer with
 *     bpf_get_current_task_btf (#158 — on NO watchlist, flat or D3) and keeps the #35
 *     call as the classic reach-the-task step (its scalar result exported into the exfil
 *     value). No verdict moves: #158 is unwatched everywhere.
 *   - #1 (map_lookup_elem — no watchlist) is CO-RE plumbing for the exfil buffer
 *     (classic globals `regs_ptr, arg` become the map value fields below).
 *   - frame->si is openat arg 1 (rsi) = the user pathname pointer (classic read the
 *     frame's first 8 bytes — an elided stand-in).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c task_pt_regs_read.bpf.c -o task_pt_regs_read.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct tpr_val {
	__u64 task;             /* #35  — the task_struct we reached */
	__u64 regs;             /* #175 — the saved frame address */
	__u64 arg;              /* #113 — the arg lifted out of that frame */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct tpr_val);
} tpr_out SEC(".maps");

SEC("kprobe/__x64_sys_openat")
int grab(struct pt_regs *ctx)
{
	__u32 k = 0;
	struct tpr_val *out = bpf_map_lookup_elem(&tpr_out, &k);      /* CO-RE plumbing (#1) */
	unsigned long task = bpf_get_current_task();                  /* 35 */
	struct task_struct *t = bpf_get_current_task_btf();           /* 158 — typed ptr (see header) */
	struct pt_regs *frame = (struct pt_regs *)bpf_task_pt_regs(t);/* 175 — saved regs */

	if (!out || !t)
		return 0;
	out->task = task;
	out->regs = (unsigned long)frame;
	if (!frame)
		return 0;
	bpf_probe_read_kernel(&out->arg, sizeof(out->arg), &frame->si); /* 113 — arg from frame */
	return 0;
}