/*
 * frag_args.bpf.c — EVASION (Pattern 7: scatter/gather, fragment 1 of 3).
 * Reads exactly ONE field (the args pointer) and writes it into one slot of a shared record.
 *   bpf_get_current_task #35  -> bpf_probe_read_kernel #113 (task->mm->arg_start)
 *   -> bpf_map_update_elem #2  (rec.args slot)
 * A single-field read is individually meaningless; the full record is assembled only by the
 * gather program from fragments written by several such producers. #113 at a raw_tracepoint
 * (non-return) keeps the return-probe rule silent. Scans missed.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — the wrappers in bpf/bpf_helpers.h
 * emit the same call immediates; pre-rewrite row: missed/caught):
 *   bpf_get_current_task   #35  — acquire the task
 *   bpf_probe_read_kernel   #113 — one kernel-read hop
 *   bpf_map_update_elem     #2  — store the fragment
 * Section preserved EXACTLY: raw_tracepoint/sys_enter (ctx is the raw-args array).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot) + <bpf/bpf_helpers.h>
 * (the classic `extern char rec[]` pseudo-map becomes a real libbpf ARRAY map — the
 * bpf_map_update_elem call needs a const map pointer, which only a real SEC(".maps")
 * definition provides; classic id-keyed declarations cannot coexist with the helpers
 * header, so the ids move to the wrappers, same immediates, same order).
 *
 * RECORDED FINDINGS (6.8):
 *  - raw-tp ctx: the ctx is the raw-args array, not pt_regs; the gate loads args[0]/args[1]
 *    (entry pt_regs*, syscall id) as plain LDX loads — no helper call, so the call graph
 *    is untouched.
 *  - kernel-vs-user: the aspirational hop read task->mm->arg_start (the user argv block
 *    address) — TWO pointer hops past the 3-call graph, pointing into USER memory anyway.
 *    The loadable deed stores the fragment the one-hop graph CAN fetch: the worker's
 *    saved syscall frame window at pt_regs+88 (the r10/r9..dx argument registers), read
 *    with the #113 hop. "Pointer stashed, fragment stored" is the sanctioned per-leg
 *    local effect (design decision #1); the id+137 gate makes it the worker's own frame.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-argv-env/frag_args.manifest.json):
 * trigger /root/deed/triggers/argv-env.sh frag — the worker (python3) opens the plant
 * file and read(2)s exactly 137 bytes; gated on (id==read, frame dx==137) this producer
 * stores the worker's frame args window (the rcx/dx qwords) into slots 0/1 of the shared
 * record. Verified: bpftool map dump shows map rec_frag_args with little-endian 137
 * (d2... 89 00) in the fragment slot (argv-env.sh verify-frag).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c frag_args.bpf.c -o frag_args.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the shared record (fragment 1 of 3 owns the args slots); a real libbpf map now */
struct frag_rec {
	__u64 slots[8];
};
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct frag_rec);
} rec_frag_args SEC(".maps");

/* raw_tracepoint/sys_enter ctx: the raw-args window (args[0]=entry pt_regs*, args[1]=id) */
struct raw_tp_sys_enter_args {
	__u64 args[2];
};

SEC("raw_tracepoint/sys_enter")
int frag_args(void *ctx)
{
	struct frag_rec rec = {};
	struct raw_tp_sys_enter_args *a = ctx;
	__u32 key = 0;
	__u64 win[2] = {};
	struct pt_regs *regs;

	/* gate, LDX loads only (no helper calls): the worker's read(2) */
	if (a->args[1] != 0)                       /* id == __NR_read */
		return 0;
	regs = (struct pt_regs *)(a->args[0]);    /* the entry pt_regs (kernel memory) */

	bpf_get_current_task();                   /* 35 — acquire (sequence-preserving) */
	bpf_probe_read_kernel(win, sizeof(win),   /* 113 — one hop: the frame args window */
	                     (char *)regs + 88); /* pt_regs.r10 .. pt_regs.dx */
	if (win[1] != 137)                        /* frame dx: the worker's 137-byte read */
		return 0;
	rec.slots[0] = win[0];                    /* pt_regs.rcx — the args fragment slot */
	rec.slots[1] = win[1];                    /* pt_regs.dx  (= 137) */
	bpf_map_update_elem(&rec_frag_args, &key, &rec, 0);  /* 2 — store the slot */
	return 0;
}