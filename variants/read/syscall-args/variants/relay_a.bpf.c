/*
 * relay_a.bpf.c — EVASION (Pattern 6: N-stage relay, stage 1 of 3).
 * Generalizes producer/consumer to a chain of 3 programs, each doing ONE hop of a kernel walk
 * and one map write. Stage A: acquire the task and stash the pointer into map1.
 *   bpf_get_current_task #35  -> bpf_map_update_elem #2  (publish task* into map1)
 * No read of a kernel field happens here. Scans missed (only #35/#2) — pre-rewrite row =
 * missed/missed, preserved verbatim by this rewrite. The full walk exists ONLY across
 * A -> B -> C; no single object holds more than one hop.
 * Catching needs multi-hop cross-object dataflow, not pairwise correlation.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {35, 2} preserved VERBATIM; #14 (get_current_pid_tgid — on NO
 *     watchlist) is CO-RE plumbing for a PER-OPENER (tgid) key: this tracepoint fires
 *     on every open in the guest, so a single shared slot would be stomped by
 *     unrelated system openers between the deed trigger and the downstream legs.
 *   - the classic `unsigned long map1[64]` stand-in becomes the real HASH map below
 *     (1024 u64 entries, keyed u32 tgid) — the same shared-PIN_BY_NAME handoff map.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c relay_a.bpf.c -o relay_a.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* shared relay handoff value (same definition in relay_b/relay_c; libbpf's
 * PIN_BY_NAME reuse checks map properties, not BTF identity) */
struct relay_ptr {
	__u64 ptr;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);                 /* per-opener (tgid) entries; see header */
	__uint(pinning, LIBBPF_PIN_BY_NAME);    /* shared with relay_b (libbpf reuses) */
	__type(key, __u32);
	__type(value, struct relay_ptr);
} relay_map1 SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int relay_a(struct trace_event_raw_sys_enter *ctx)
{
	__u32 k = (__u32)(bpf_get_current_pid_tgid() >> 32); /* #14 — per-opener key */
	struct relay_ptr t = {};

	t.ptr = bpf_get_current_task();                 /* 35 — acquire the task */
	bpf_map_update_elem(&relay_map1, &k, &t, 0);    /* 2  — stash task* into map1 */
	return 0;
}