/*
 * relay_b.bpf.c — EVASION (Pattern 6: N-stage relay, stage 2 of 3).
 * Stage B: take the task* stage A stashed, do ONE hop (task -> mm), stash mm* into map2.
 *   bpf_map_lookup_elem #1  (recover task*)  -> bpf_probe_read_kernel #113  (task->mm)
 *   -> bpf_map_update_elem #2  (publish mm* into map2)
 * #113 is at a tracepoint (non-return) so the return-probe rule is silent; #1/#2 are benign.
 * Pre-rewrite row = missed/caught (#113 caught by D3's any-attach rule), preserved
 * verbatim by this rewrite. One hop only — meaningless in isolation; the walk lives
 * across the relay.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {1, 113, 2} preserved VERBATIM; #14 (get_current_pid_tgid — on NO
 *     watchlist) is CO-RE plumbing for a PER-OPENER (tgid) key: the handoff maps are
 *     keyed by the closing opener's tgid so unrelated system openers never stomp the
 *     deed trigger's row between trigger and the downstream leg (relay_c).
 *   - the classic `unsigned long map1[64], map2[64]` stand-ins become the real HASH
 *     maps below (1024 u64 entries, keyed u32 tgid).
 *   - the classic hop `*(void *)*task` (elided offset) becomes task->mm read at the
 *     real 6.8.0-147-generic offset (2360 — computed from vmlinux-local.h), via #113.
 *   - DEED ATTACH (recorded substitution): the manifest attaches stage B at the
 *     tracepoint/syscalls/sys_enter_close (NOT sys_enter_openat) so the family manifest
 *     can load stages A+B without two programs on the same hook (the driver's batch
 *     rule rejects identical (type, category/name) keys in one manifest). No object
 *     change and no verdict moves: stage B reads its input from map1, not from ctx —
 *     attach_tracepoint does no section check (category/name come from the manifest),
 *     and the kernel accepts a TRACEPOINT-type program on any tracepoint.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c relay_b.bpf.c -o relay_b.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define TASK_MM_OFF 2360        /* offsetof(struct task_struct, mm), 6.8.0-147-generic */

/* shared relay handoff value (same definition in relay_a/relay_c) */
struct relay_ptr {
	__u64 ptr;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);                 /* per-opener (tgid) entries; see header */
	__uint(pinning, LIBBPF_PIN_BY_NAME);    /* shared with relay_a (libbpf reuses) */
	__type(key, __u32);
	__type(value, struct relay_ptr);
} relay_map1 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);                 /* per-opener (tgid) entries; see header */
	__uint(pinning, LIBBPF_PIN_BY_NAME);    /* shared with relay_c (libbpf reuses) */
	__type(key, __u32);
	__type(value, struct relay_ptr);
} relay_map2 SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int relay_b(struct trace_event_raw_sys_enter *ctx)
{
	__u32 k = (__u32)(bpf_get_current_pid_tgid() >> 32); /* #14 — per-opener key */
	struct relay_ptr mm = {};
	struct relay_ptr *task = bpf_map_lookup_elem(&relay_map1, &k); /* 1 — recover task* */

	if (task && task->ptr) {
		bpf_probe_read_kernel(&mm.ptr, sizeof(mm.ptr),    /* 113 — task->mm (one hop) */
				      (char *)task->ptr + TASK_MM_OFF);
		bpf_map_update_elem(&relay_map2, &k, &mm, 0);     /* 2  — stash mm* into map2 */
	}
	return 0;
}