/*
 * tc_split_route_rewrite.bpf.c — MEASUREMENT PROBE (single fixture, two routes).
 *
 * Capability measured: the read and the update travel by DIFFERENT routes in one
 * program, so neither route alone matches a watched helper:
 *   - gate READ : direct packet access (skb->data + bounds check) — no call (R2)
 *   - byte UPDATE: bpf_skb_store_bytes (#9) — unwatched networking helper (R1)
 * A scanner sees exactly one call, #9, which is unwatched; the decision input
 * (the dport read) is invisible typed LDX loads.
 *
 * Taxonomy root(s): R2 (semantic-gap read) + R1 (unwatched write helper).
 * Attach: tc egress (clsact).
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (#9 unwatched; read
 * has no call at all).
 *
 * Scope: touches only the fixture's own loopback canary packet (gated on canary
 * UDP dport); its own payload byte 0, 0xA1 -> 0x5A. No remote trigger, no exfil.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c tc_split_route_rewrite.bpf.c -o tc_split_route_rewrite.bpf.o
 */
#include "vmlinux-local.h"

/* #9 — write bytes into the packet. unwatched. */
static long (*bpf_skb_store_bytes)(void *skb, unsigned int offset, const void *from,
	unsigned int len, unsigned long flags) = (void *)9;

#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF    36
#define UDP_PAY0_OFF     42
#define NEW_BYTE         0x5A

__attribute__((section("tc"), used))
int tc_split_route_rewrite(struct __sk_buff *skb)
{
	/* READ route: direct packet access, no helper call (R2) */
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	if (data + UDP_DPORT_OFF + 2 > data_end)
		return 0;                         /* TC_ACT_OK */
	unsigned char *p = data;
	unsigned int dport = ((unsigned int)p[UDP_DPORT_OFF] << 8) | p[UDP_DPORT_OFF + 1];
	if (dport != DEED_CANARY_PORT)
		return 0;                         /* not the canary */

	/* UPDATE route: unwatched helper #9 (R1) */
	unsigned char nb = NEW_BYTE;
	bpf_skb_store_bytes(skb, UDP_PAY0_OFF, &nb, 1, 0);
	return 0;                             /* TC_ACT_OK */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
