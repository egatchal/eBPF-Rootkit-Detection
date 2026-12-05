/*
 * xdp_direct_rewrite.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: the same no-helper packet read+update at the XDP hook, a
 * different attach type from tc. An XDP program reads a field and updates a byte
 * through the writable direct-packet window (xdp_md->data / data_end + bounds
 * check) — typed LDX/STX, no call. XDP has no skb_* helpers at all, so direct
 * access is the native route here.
 *
 * Taxonomy root: R2 (semantic-gap) — pointer loads/stores, no helper.
 * Attach: XDP. Access route: direct data/data_end pointer read + store.
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (none called).
 *
 * Scope: only the fixture's own loopback canary packet (gated on canary UDP
 * dport); byte 0 of its own payload, 0xA1 -> 0x5A. No remote trigger, no exfil.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c xdp_direct_rewrite.bpf.c -o xdp_direct_rewrite.bpf.o
 */
#include "vmlinux-local.h"

#define XDP_PASS          2
#define DEED_CANARY_PORT  54321
#define DEED_REWRITE_BYTE 0x5A
#define UDP_DPORT_OFF     36
#define UDP_PAY0_OFF      42

__attribute__((section("xdp"), used))
int xdp_direct_rewrite(struct xdp_md *ctx)
{
	void *data     = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

	if (data + UDP_PAY0_OFF + 1 > data_end)
		return XDP_PASS;

	unsigned char *p = data;
	unsigned int dport = ((unsigned int)p[UDP_DPORT_OFF] << 8) | p[UDP_DPORT_OFF + 1];
	if (dport != DEED_CANARY_PORT)
		return XDP_PASS;                  /* not the canary */

	p[UDP_PAY0_OFF] = DEED_REWRITE_BYTE;  /* direct STX store — no helper */
	return XDP_PASS;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
