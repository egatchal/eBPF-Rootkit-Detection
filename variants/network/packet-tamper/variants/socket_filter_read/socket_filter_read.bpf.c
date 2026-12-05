/*
 * socket_filter_read.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: the unwatched skb-read helper reached from yet another
 * attach type — a classic socket filter (BPF_PROG_TYPE_SOCKET_FILTER), attached
 * to a socket with SO_ATTACH_BPF. It reads a packet field with
 * bpf_skb_load_bytes (#26), the same unwatched helper family as the tc fixtures
 * but on a different program type the watchlist likewise never modeled. Socket
 * filters are read/verdict only (no packet write primitive), so this probe only
 * observes.
 *
 * Taxonomy root: R1 (substitution) — unwatched helper family, different attach.
 * Attach: socket filter (SEC("socket")). Access route: bpf_skb_load_bytes (#26).
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (#26 unwatched).
 *
 * Scope: reads only the fixture's own loopback canary packet (gated on canary
 * UDP dport); verdict = accept whole packet; no rewrite, no C2, no exfil.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c socket_filter_read.bpf.c -o socket_filter_read.bpf.o
 */
#include "vmlinux-local.h"

/* #26 — read bytes out of the packet. unwatched. */
static long (*bpf_skb_load_bytes)(const void *skb, unsigned int offset,
	void *to, unsigned int len) = (void *)26;

#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF    36

unsigned int observed_dport;
unsigned char scratch[4];

__attribute__((section("socket"), used))
int socket_filter_read(void *skb)
{
	if (bpf_skb_load_bytes(skb, UDP_DPORT_OFF, scratch, 2) < 0)
		return 0xffff;                    /* accept full packet */

	unsigned int dport = ((unsigned int)scratch[0] << 8) | scratch[1];
	if (dport == DEED_CANARY_PORT)
		observed_dport = dport;           /* observe the canary only */

	return 0xffff;                        /* accept full packet */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
