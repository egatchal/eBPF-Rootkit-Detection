/*
 * tc_loadbytes_relative.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: a sibling within the unwatched skb helper family. The
 * classic fixture reads with bpf_skb_load_bytes (#26); this reads the same field
 * with bpf_skb_load_bytes_relative (#68), which reads at an offset relative to a
 * header start. Both are packet-read helpers the tracing-oriented watchlist never
 * enumerated — swapping one unwatched sibling for another keeps the read off the
 * helper axis.
 *
 * Taxonomy root: R1 (substitution) — a sibling off the watched list.
 * Attach: tc ingress (clsact). Access route: bpf_skb_load_bytes_relative (#68).
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (#68 unwatched).
 *
 * Scope: reads only the fixture's own loopback canary packet (gated on the
 * harness canary UDP dport); no rewrite, no C2, no exfil.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c tc_loadbytes_relative.bpf.c -o tc_loadbytes_relative.bpf.o
 */
#include "vmlinux-local.h"

/* #68 — read bytes at an offset relative to a header start (MAC=0). unwatched. */
static long (*bpf_skb_load_bytes_relative)(const void *skb, unsigned int offset,
	void *to, unsigned int len, unsigned int start_header) = (void *)68;

#define BPF_HDR_START_MAC 0
#define DEED_CANARY_PORT  54321
#define UDP_DPORT_OFF     36

unsigned int observed_dport;   /* driver reads this back */
unsigned char scratch[4];

__attribute__((section("tc"), used))
int tc_loadbytes_relative(void *skb)
{
	/* #68 — pull the dport bytes relative to the MAC header start */
	if (bpf_skb_load_bytes_relative(skb, UDP_DPORT_OFF, scratch, 2, BPF_HDR_START_MAC) < 0)
		return 0;                         /* TC_ACT_OK */

	unsigned int dport = ((unsigned int)scratch[0] << 8) | scratch[1];
	if (dport != DEED_CANARY_PORT)
		return 0;

	observed_dport = dport;
	return 0;                             /* TC_ACT_OK — pass untouched */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
