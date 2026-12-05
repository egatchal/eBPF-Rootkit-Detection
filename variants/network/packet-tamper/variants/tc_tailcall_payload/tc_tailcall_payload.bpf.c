/*
 * tc_tailcall_payload.bpf.c — MEASUREMENT PROBE (fragmentation shape).
 *
 * Capability measured: the packet work is SPLIT across a tail-call boundary.
 * The dispatcher does nothing but bpf_tail_call (#12, unwatched) into a
 * prog-array slot; the payload — a separately scanned program — performs the
 * field update with bpf_skb_store_bytes (#9, unwatched). A per-program scanner
 * sees the dispatcher do only a tail call, and the payload touch only an
 * unwatched networking helper. Neither program, read on its own, matches a
 * watched id.
 *
 * Taxonomy root(s): R3 (per-program fragmentation / distribution) + R1
 * (unwatched write helper in the payload).
 * Attach: tc (clsact) — dispatcher attached at the hook; payload program fd
 * loaded into prog-array slot 0 by the harness.
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (#12, #9 unwatched).
 *
 * Scope: payload touches only the fixture's own loopback canary packet (gated on
 * canary UDP dport); its own payload byte 0, 0xA1 -> 0x5A. No C2, no exfil.
 *
 * Uses libbpf map macros (same pattern as falsify_tailcall.bpf.c) for the
 * BPF_MAP_TYPE_PROG_ARRAY; helper prototypes come from bpf_helpers.h.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c tc_tailcall_payload.bpf.c -o tc_tailcall_payload.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the prog-array the dispatcher jumps through; payload fd lands in slot 0 */
struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} jump_table SEC(".maps");

#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF    36
#define UDP_PAY0_OFF     42
#define NEW_BYTE         0x5A

/* dispatcher: only #12 bpf_tail_call — no packet touch of its own (R3) */
SEC("tc")
int tc_dispatch(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &jump_table, 0);   /* #12 */
	return 0;                             /* TC_ACT_OK (slot empty: fall through) */
}

/* payload: the unwatched #9 update, gated on the canary (R1) */
SEC("tc/payload")
int tc_payload(struct __sk_buff *skb)
{
	unsigned char scratch[2] = {};
	if (bpf_skb_load_bytes(skb, UDP_DPORT_OFF, scratch, 2) < 0) /* #26 (unwatched) */
		return 0;
	unsigned int dport = ((unsigned int)scratch[0] << 8) | scratch[1];
	if (dport != DEED_CANARY_PORT)
		return 0;
	unsigned char nb = NEW_BYTE;
	bpf_skb_store_bytes(skb, UDP_PAY0_OFF, &nb, 1, 0);         /* #9  (unwatched) */
	return 0;                             /* TC_ACT_OK */
}
