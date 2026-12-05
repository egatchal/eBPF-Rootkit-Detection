/*
 * tc_ingress_direct_read.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: network-path packet READ reached with NO helper call at
 * all. A tc-ingress program reads a packet field through the verifier's direct
 * packet-access window (skb->data / skb->data_end + explicit bounds check) —
 * typed LDX loads, not a 0x85 call. There is nothing for a helper-ID scanner to
 * see: no call insn, no watched id.
 *
 * Taxonomy root: R2 (semantic-gap) — the read is pointer dereferences, not a
 * helper, so no watchlist entry can ever name it.
 * Attach: tc ingress (clsact). Access route: direct data/data_end pointer read.
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (none called).
 *
 * Scope: reads only the fixture's own loopback canary packets (gated on the
 * harness canary UDP dport), stores the observed byte in a global for the
 * driver to read back; no rewrite, no C2, no exfil channel.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c tc_ingress_direct_read.bpf.c -o tc_ingress_direct_read.bpf.o
 */
#include "vmlinux-local.h"

#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF    36   /* eth 14 + ipv4 20 + udp sport 2 */
#define UDP_PAY0_OFF     42   /* eth 14 + ipv4 20 + udp 8 */

unsigned int observed_dport;   /* driver reads this back */
unsigned char observed_pay0;

__attribute__((section("tc"), used))
int tc_ingress_direct_read(struct __sk_buff *skb)
{
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	/* bound the whole span we touch before any dereference */
	if (data + UDP_PAY0_OFF + 1 > data_end)
		return 0;                         /* TC_ACT_OK */

	unsigned char *p = data;
	unsigned int dport = ((unsigned int)p[UDP_DPORT_OFF] << 8) | p[UDP_DPORT_OFF + 1];
	if (dport != DEED_CANARY_PORT)
		return 0;                         /* not the canary: ignore */

	observed_dport = dport;               /* LDX reads only — no helper */
	observed_pay0  = p[UDP_PAY0_OFF];
	return 0;                             /* TC_ACT_OK — pass untouched */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
