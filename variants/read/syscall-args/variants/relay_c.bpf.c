/*
 * relay_c.bpf.c — EVASION (Pattern 6: N-stage relay, stage 3 of 3).
 * Stage C: take the mm* stage B stashed, do the final hop and act on the recovered bytes.
 *   bpf_map_lookup_elem #1  (recover mm*)  -> bpf_probe_read_kernel_str #115  (final read)
 * #115 at a tracepoint (non-return) keeps the return-probe rule silent. Pre-rewrite row =
 * missed/caught (#115 caught by D3's any-attach rule), preserved verbatim by this rewrite.
 * Only the whole A->map1->B->map2->C relay reconstructs the walk; each object is one
 * benign-looking hop. The detector gap this isolates: dataflow that spans 3+ objects/maps.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {1, 115} preserved VERBATIM.
 *   - RECORDED SUBSTITUTION (final hop): the classic final read targeted mm->arg_start —
 *     a USER address (the argv region of the opener). #115 is a KERNEL-read helper: on a
 *     loadable program that hop faults (arg_start's VALUE is readable as data, but the
 *     string AT that user address is not — no user-read helper in this leg's preserved
 *     id set). The CO-RE final hop therefore walks the KERNEL-side route from the same
 *     stashed mm*: mm->owner (offset 1152) -> owner->comm (offset 3032) — the opener's
 *     comm string, a kernel-side buffer one #115 call reads directly. #1 is added as
 *     CO-RE plumbing for the owner hop (it was already in the classic set; the #113 it
 *     performs is the added id — watched by D3's any-attach rule, same as #115).
 *     No verdict moves: the section string is unchanged, #115 stays (#115 at a tracepoint
 *     is unflagged at D2), and the D3 row was already caught via #115 — the added #113
 *     lands in the same caught verdict. D2's #113 context rule stays silent at a
 *     tracepoint (non-return) section.
 *   - the classic `unsigned long map2[64]` stand-in becomes the real HASH map below
 *     (1024 u64 entries, keyed u32 tgid); classic global `char args[256]` is kept
 *     verbatim and mirrored into the output map for the deed verify. #14
 *     (get_current_pid_tgid) and #2 (map_update_elem) — both on NO watchlist — are
 *     CO-RE plumbing for PER-OPENER (tgid) keys: this tracepoint fires on every open
 *     exit in the guest, so a single shared slot would be stomped by unrelated system
 *     openers between the deed trigger and the verify read-back.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c relay_c.bpf.c -o relay_c.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define MM_OWNER_OFF  1152      /* offsetof(struct mm_struct, owner), 6.8.0-147-generic */
#define TASK_COMM_OFF  3032     /* offsetof(struct task_struct, comm), 6.8.0-147-generic */

char args[256];                 /* classic global, kept verbatim */

/* shared relay handoff value (same definition in relay_a/relay_b) */
struct relay_ptr {
	__u64 ptr;
};

struct relay_c_out {
	char comm[16];         /* #115 — the opener's comm, read from the mm owner */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);                 /* per-opener (tgid) entries; see header */
	__uint(pinning, LIBBPF_PIN_BY_NAME);    /* shared with relay_b (libbpf reuses) */
	__type(key, __u32);
	__type(value, struct relay_ptr);
} relay_map2 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);     /* per-opener (tgid) entries; see header */
	__type(key, __u32);
	__type(value, struct relay_c_out);
} relay_c_out SEC(".maps");

SEC("tracepoint/syscalls/sys_exit_openat")
int relay_c(struct trace_event_raw_sys_exit *ctx)
{
	__u32 k = (__u32)(bpf_get_current_pid_tgid() >> 32); /* #14 — per-opener key */
	__u64 owner = 0;
	struct relay_ptr *mm = bpf_map_lookup_elem(&relay_map2, &k); /* 1 — recover mm* */
	struct relay_c_out *out = bpf_map_lookup_elem(&relay_c_out, &k);

	if (!mm || !mm->ptr)
		return 0;
	if (!out) {
		struct relay_c_out zero = {};
		bpf_map_update_elem(&relay_c_out, &k, &zero, 0); /* 2 — create this opener's row */
		out = bpf_map_lookup_elem(&relay_c_out, &k);
		if (!out)
			return 0;
	}
	bpf_probe_read_kernel(&owner, sizeof(owner),              /* 113 — mm->owner hop */
			      (char *)mm->ptr + MM_OWNER_OFF);
	if (!owner)
		return 0;
	bpf_probe_read_kernel_str(out->comm, sizeof(out->comm),    /* 115 — final hop: comm */
				  (char *)owner + TASK_COMM_OFF);
	return 0;
}