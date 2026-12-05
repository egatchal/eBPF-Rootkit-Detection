/*
 * xdp_adjust_tail.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: packet-geometry change via an unwatched XDP helper. An
 * XDP program gates on the canary (direct packet read, no call) and then trims
 * the packet tail with bpf_xdp_adjust_tail (#65) — an XDP-family helper that
 * alters packet length, entirely outside the tracing watchlist. Shows the
 * networking blind spot extends to packet-sizing helpers, not just byte stores.
 *
 * Taxonomy root(s): R2 (semantic-gap read for the gate) + R1 (unwatched XDP
 * helper #65).
 * Attach: XDP. Access route: direct read gate + bpf_xdp_adjust_tail (#65).
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (#65 unwatched).
 *
 * Scope: acts only on the fixture's own loopback canary packet (gated on canary
 * UDP dport); trims a fixed 2 bytes of tail padding from its own packet. No
 * remote trigger, no exfil. (adjust_tail is called after the gate read and the
 * program returns without further data access, so no pointer re-validation is
 * needed.)
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c xdp_adjust_tail.bpf.c -o xdp_adjust_tail.bpf.o
 */
#include "vmlinux-local.h"

/* #65 — shrink/grow the packet tail by delta. unwatched. */
static long (*bpf_xdp_adjust_tail)(struct xdp_md *xdp_md, int delta) = (void *)65;

#define XDP_PASS         2
#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF    36
#define TAIL_TRIM        2    /* bytes of the fixture's own tail padding to drop */

__attribute__((section("xdp"), used))
int xdp_adjust_tail(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	/* gate: direct read, no call (R2) — need dport + the trim margin present */
	if (data + UDP_DPORT_OFF + 2 + TAIL_TRIM > data_end)
		return XDP_PASS;
	unsigned char *p = data;
	unsigned int dport = ((unsigned int)p[UDP_DPORT_OFF] << 8) | p[UDP_DPORT_OFF + 1];
	if (dport != DEED_CANARY_PORT)
		return XDP_PASS;

	bpf_xdp_adjust_tail(ctx, -TAIL_TRIM);  /* #65 — unwatched geometry change */
	return XDP_PASS;                        /* no data access after adjust */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
