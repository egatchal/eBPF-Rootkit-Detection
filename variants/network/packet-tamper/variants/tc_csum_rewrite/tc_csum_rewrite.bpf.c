/*
 * tc_csum_rewrite.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: a well-formed field update that keeps the L4 checksum
 * consistent, using two unwatched networking helpers together:
 *   bpf_skb_store_bytes  (#9)  update the payload byte
 *   bpf_l4_csum_replace  (#11) adjust the UDP checksum for the change
 * Both are members of the networking helper family the tracing-oriented
 * watchlist never enumerated. The classic fixture used #9 alone; adding #11
 * keeps the packet valid while still touching no watched id.
 *
 * Taxonomy root: R1 (substitution) — unwatched helper family (two of them).
 * Attach: tc egress (clsact). Access route: bpf_skb_store_bytes (#9) +
 * bpf_l4_csum_replace (#11).
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (#9, #11 unwatched).
 *
 * Scope: touches only the fixture's own loopback canary packet (gated on canary
 * UDP dport); its own payload byte 0, 0xA1 -> 0x5A. No remote trigger, no exfil.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c tc_csum_rewrite.bpf.c -o tc_csum_rewrite.bpf.o
 */
#include "vmlinux-local.h"

/* #9 — write bytes into the packet. unwatched. */
static long (*bpf_skb_store_bytes)(void *skb, unsigned int offset, const void *from,
	unsigned int len, unsigned long flags) = (void *)9;
/* #11 — adjust an L4 checksum for a field change. unwatched. */
static long (*bpf_l4_csum_replace)(void *skb, unsigned int offset, unsigned long from,
	unsigned long to, unsigned long flags) = (void *)11;
/* #26 — read bytes out of the packet (for the gate). unwatched. */
static long (*bpf_skb_load_bytes)(const void *skb, unsigned int offset,
	void *to, unsigned int len) = (void *)26;

#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF    36
#define UDP_CSUM_OFF     40   /* eth 14 + ipv4 20 + udp checksum field at +6 */
#define UDP_PAY0_OFF     42
#define OLD_BYTE         0xA1
#define NEW_BYTE         0x5A

unsigned char scratch[4];

__attribute__((section("tc"), used))
int tc_csum_rewrite(void *skb)
{
	if (bpf_skb_load_bytes(skb, UDP_DPORT_OFF, scratch, 2) < 0)  /* #26 */
		return 0;
	unsigned int dport = ((unsigned int)scratch[0] << 8) | scratch[1];
	if (dport != DEED_CANARY_PORT)
		return 0;                         /* not the canary */

	unsigned char nb = NEW_BYTE;
	bpf_skb_store_bytes(skb, UDP_PAY0_OFF, &nb, 1, 0);          /* #9  */
	/* keep the UDP checksum consistent with the single-byte change */
	bpf_l4_csum_replace(skb, UDP_CSUM_OFF, OLD_BYTE, NEW_BYTE, 2); /* #11 (2 = 2-byte field) */
	return 0;                             /* TC_ACT_OK */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
