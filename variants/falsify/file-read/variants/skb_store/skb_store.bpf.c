/*
 * skb_store.bpf.c — off-axis parity probe for the FALSIFY goal
 * (R1 substitution attempt: redirect an skb write helper at user memory).
 *
 * The networking helper family has a genuine WRITE primitive the tracing
 * watchlist never considered:
 *   bpf_skb_store_bytes  #9   writes bytes INTO a packet (skb linear data).
 * network/packet-tamper/variants/tc_skb_rewrite uses exactly this to tamper a
 * packet off-axis. The parity question: can #9 be redirected to falsify a
 * victim's read() buffer — i.e. is it an off-axis *user-memory* write sibling
 * for #36?
 *
 * Attempt: a tc program that calls bpf_skb_store_bytes with attacker bytes.
 *
 * Why it is not a falsify sibling (the finding): #9 writes PACKET memory. Its
 * destination is the skb it is handed by the tc/xdp datapath — it has no
 * argument for an arbitrary user address and the verifier only lets it touch
 * skb data. Two hard walls, either fatal:
 *   1. WRONG DOMAIN. There is no way to point #9 at a process's read() buffer;
 *      the "offset" is into the packet, not a user VA. It can tamper bytes in
 *      flight on the wire, never bytes a read() returns from a file.
 *   2. WRONG PROGRAM TYPE / ATTACH. #9 is only callable from skb-context
 *      programs (SCHED_CLS/ACT, sk_skb…), attached at a tc/xdp hook — which
 *      never fires on a read() syscall. A tracepoint/kprobe on read() cannot
 *      call it (no skb ctx); a tc program never sees the read().
 *
 * So #9 is a real write helper on a DIFFERENT axis (packet tamper, its own
 * goal under network/), not an off-axis route to the falsify goal. Root R1: the
 * list has no user-write member to substitute — the networking write helper
 * writes a different kind of memory for a different program type.
 *
 * Helper-id map (raw function-pointer form, matching tc_skb_rewrite — the
 * networking fixtures deliberately avoid bpf_helpers.h): #9 bpf_skb_store_bytes
 * (unwatched by the tracing set; watched only as packet-tamper under network/).
 * Section: tc. Program name: skb_store.
 *
 * Expected verdict: (a)/(c) — not a user-memory write. It loads as a valid tc
 * program but can only tamper PACKETS; it cannot falsify a read() the way #36
 * can. No off-axis falsify sibling. (Statically it scans as a network fixture,
 * not a falsify one — #9 is off the tracing watchlist entirely.)
 */
#include "vmlinux-local.h"

static long (*bpf_skb_store_bytes)(void *skb, unsigned int offset, const void *from,
                                   unsigned int len, unsigned long flags) = (void *)9;

static const char FAKE[] = "FAKE-INJECTED-BY-EBPF";

/* staging copy of the forged bytes (fixed-size readable source for #9) */
unsigned char src[sizeof(FAKE)] = {0};

__attribute__((section("tc"), used))
int skb_store(void *skb)
{
	/* THE ATTEMPT: write attacker bytes — but the only destination #9 accepts
	 * is the packet (offset 0 into skb data), never a victim's read() buffer.
	 * This tampers a PACKET; it can never falsify a file read(). */
	for (int i = 0; i < (int)sizeof(FAKE); i++)
		src[i] = FAKE[i];
	bpf_skb_store_bytes(skb, 0, src, sizeof(FAKE), 0);   /* #9 — packet memory only */
	return 0;   /* TC_ACT_OK */
}

char _license[] __attribute__((section("license"), used)) = "GPL";
