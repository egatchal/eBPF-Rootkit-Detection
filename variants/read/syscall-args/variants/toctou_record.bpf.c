/*
 * toctou_record.bpf.c — coverage fixture (Pattern 5: temporal split, half 1 of 2).
 * At syscall entry, stash the user-pointer value into a map (map_update_elem #2). No read of
 * the pointed-to memory happens here. Scans missed (only #2 plumbing) — pre-rewrite row =
 * missed/missed, preserved verbatim by this rewrite. The companion toctou_reader.bpf.c reads
 * it later, from a different program/time — splitting "get pointer" from "dereference it".
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper id {2} preserved VERBATIM.
 *   - the classic `unsigned long saved[64]` stand-in becomes the real HASH map below
 *     (keyed by the opener's tgid so concurrent openats do not trample each other;
 *     the reader uses the same key). #14 (get_current_pid_tgid — on NO watchlist) is
 *     added as CO-RE plumbing for that key.
 *   - RECORDED SUBSTITUTION (pointer value): the classic `uptr = (unsigned long)ctx`
 *     was an elided stand-in (ctx is not the pointer). The CO-RE version lifts the real
 *     openat arg-1 slot: at __x64_sys_openat ENTRY, si (rsi) holds the user pathname
 *     pointer — a typed load.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c toctou_record.bpf.c -o toctou_record.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct toctou_saved {
	__u64 uptr;            /* the user pathname pointer value — remembered, not read */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);    /* per-opener (tgid) entries: system opener churn fills 16 */
	__uint(pinning, LIBBPF_PIN_BY_NAME);   /* shared with toctou_reader (libbpf reuses) */
	__type(key, __u32);
	__type(value, struct toctou_saved);
} toctou_saved SEC(".maps");

SEC("kprobe/__x64_sys_openat")
int record(struct pt_regs *ctx)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;  /* CO-RE plumbing (#14): key by tgid */
	struct toctou_saved s = {};

	s.uptr = ctx->si;                               /* typed load: openat arg 1 (user ptr) */
	bpf_map_update_elem(&toctou_saved, &tgid, &s, 0); /* 2 — remember the pointer */
	return 0;
}