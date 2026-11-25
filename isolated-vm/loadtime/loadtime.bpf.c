// Load-time helper-ID monitor (CO-RE). Benign defensive tooling.
// Two kprobes give the KERNEL's own view of a BPF_PROG_LOAD:
//   bpf_check(prog, attr, ...)                  entry of the verifier  -> LOAD_BEGIN (+ prog_name from attr)
//   check_helper_call[.isra.N](env, insn, idx)  per helper-call insn   -> helper id = insn->imm
// On the Ubuntu 6.8 guest the compiler emitted check_helper_call as an ISRA clone
// (check_helper_call.isra.0); a kprobe on it works and `insn` is still the 2nd argument (RSI).
// check_helper_call runs BEFORE the verifier rewrites insn->imm (do_misc_fixups), so imm is the raw id.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "loadtime.h"

// Minimal x86_64 pt_regs (CO-RE-relocated against the guest's BTF).
struct pt_regs {
	unsigned long r15, r14, r13, r12, bp, bx, r11, r10, r9, r8, ax, cx, dx, si, di,
		orig_ax, ip, cs, flags, sp, ss;
} __attribute__((preserve_access_index));

struct tstate { __u64 seq; char name[16]; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024);
	 __type(key, __u32); __type(value, struct tstate); } cur SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 20); } rb SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
	 __type(key, __u32); __type(value, __u64); } drops SEC(".maps");  // dropped events: must stay 0
static __always_inline void drop(void) { __u32 k = 0; __u64 *d = bpf_map_lookup_elem(&drops, &k); if (d) __sync_fetch_and_add(d, 1); }
__u64 nseq;  // load sequence counter

SEC("kprobe")
int on_bpf_check(struct pt_regs *ctx)
{
	union bpf_attr *attr = (union bpf_attr *)BPF_CORE_READ(ctx, si);
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct tstate st = {};
	st.seq = __sync_fetch_and_add(&nseq, 1) + 1;
	bpf_core_read_str(st.name, sizeof(st.name), &attr->prog_name);
	if (bpf_map_update_elem(&cur, &tid, &st, BPF_ANY)) drop();
	struct lt_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) { drop(); return 0; }
	e->type = LT_BEGIN; e->pid = bpf_get_current_pid_tgid() >> 32; e->id = 0; e->seq = st.seq;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__builtin_memcpy(e->name, st.name, sizeof(e->name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

SEC("kprobe")
int on_check_helper_call(struct pt_regs *ctx)
{
	struct bpf_insn *insn = (struct bpf_insn *)BPF_CORE_READ(ctx, si);
	__u32 tid = (__u32)bpf_get_current_pid_tgid();
	struct tstate *st = bpf_map_lookup_elem(&cur, &tid);
	if (!st) { drop(); return 0; }  // helper check with no BEGIN state (map update failed): count it
	__u8 code = 0; __s32 imm = 0;
	bpf_core_read(&code, sizeof(code), &insn->code);
	bpf_core_read(&imm, sizeof(imm), &insn->imm);
	if (code != (BPF_JMP | BPF_CALL)) return 0;  // sanity: must be a call insn
	struct lt_event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) { drop(); return 0; }
	e->type = LT_HELPER; e->pid = bpf_get_current_pid_tgid() >> 32; e->id = imm; e->seq = st->seq;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	__builtin_memcpy(e->name, st->name, sizeof(e->name));
	bpf_ringbuf_submit(e, 0);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
