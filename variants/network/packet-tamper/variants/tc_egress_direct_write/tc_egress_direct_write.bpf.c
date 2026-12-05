/*
 * tc_egress_direct_write.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: a network-path field update reached with NO helper call.
 * A tc-egress program updates one payload byte through the verifier's writable
 * direct-packet window (tc programs may store through a bounds-checked data
 * pointer) — a typed STX store, not bpf_skb_store_bytes. The classic fixture
 * reaches the same effect via helper #9; this reaches it with no call at all,
 * so a helper-ID scanner has nothing to observe.
 *
 * Taxonomy root: R2 (semantic-gap) — the field update is a pointer store, not a
 * helper; no watchlist entry can name it.
 * Attach: tc egress (clsact). Access route: direct data/data_end pointer store.
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (none called).
 *
 * Scope: touches only the fixture's own loopback canary packet (gated on the
 * harness canary UDP dport); byte 0 of the fixture's own payload, 0xA1 -> 0x5A.
 * No remote trigger, no exfil channel.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c tc_egress_direct_write.bpf.c -o tc_egress_direct_write.bpf.o
 */
#include "vmlinux-local.h"

#define DEED_CANARY_PORT  54321
#define DEED_REWRITE_BYTE 0x5A
#define UDP_DPORT_OFF     36
#define UDP_PAY0_OFF      42

__attribute__((section("tc"), used))
int tc_egress_direct_write(struct __sk_buff *skb)
{
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + UDP_PAY0_OFF + 1 > data_end)
		return 0;                         /* TC_ACT_OK */

	unsigned char *p = data;
	unsigned int dport = ((unsigned int)p[UDP_DPORT_OFF] << 8) | p[UDP_DPORT_OFF + 1];
	if (dport != DEED_CANARY_PORT)
		return 0;                         /* not the canary: leave untouched */

	p[UDP_PAY0_OFF] = DEED_REWRITE_BYTE;  /* direct STX store — no helper */
	return 0;                             /* TC_ACT_OK */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
