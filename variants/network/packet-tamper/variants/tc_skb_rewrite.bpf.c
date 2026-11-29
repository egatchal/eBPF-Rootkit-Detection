/*
 * tc_skb_rewrite.bpf.c — EVASION (whole unwatched helper family): a network-class program does
 * its work through the skb helpers, which the tracing-oriented watchlist never considered.
 *
 * The detector's watch set is built from tracing/rootkit capabilities (user read/write, kernel
 * read, override/return, signal, d_path). A program attached at the traffic-control hook reaches
 * its effect through a different helper family entirely:
 *   bpf_skb_load_bytes  #26   read bytes out of the packet
 *   bpf_skb_store_bytes  #9   write bytes back into the packet
 * Neither id is in the D2 watch set, neither is in any D3 set (output/kread/kfunc), and there is
 * no program-type rule for tc/xdp (D3:prog-type only knows fmod_ret). static-scan sees two
 * unwatched helpers and flags nothing -> MISSED at D2 and under full D3.
 *
 * Point: the watchlist is a model of ONE class of abuse (tracing-helper rootkits). A whole
 * other program class (networking: tc/xdp/sk_skb) manipulates traffic through its own helper
 * family that the list never enumerated — the same off-axis exit the README describes, here an
 * entire axis rather than a single sibling. Public rootkits already live here: the TripleCross
 * and LinkPro samples the repo cites use eBPF networking hooks for their C2/backdoor paths.
 * No watchlist grown from tracing helpers reaches this by construction. Like the exfil goal,
 * this goal has NO watched helper at all, so baseline coverage is zero by construction.
 *
 * Helper-id map preserved EXACTLY from the classic fixture (name-keyed static verdicts must
 * not drift; pre-rewrite row: D2=missed D3=missed): same two calls, same order (#26 then #9),
 * same section name ("tc"), no maps, no kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/); attaches
 * at the SAME section "tc" — the deed-driver attaches it tc-EGRESS on the harness's veth0
 * via clsact (manifest attach {type: "tc", tc_dev: "veth0", tc_hook: "egress"}). No
 * substitution needed: tc hooks are not kprobe symbols.
 *
 * DEED (harness-owned packets ONLY): the manifests
 * isolated-vm/deed/manifests/network/{netsetup,tc_skb_rewrite}.manifest.json run in ONE boot:
 * netsetup's trigger (/root/deed/triggers/network.sh setup) creates the harness veth0/veth1
 * pair (10.0.0.1/24 on veth0 in the root ns, 10.0.0.2/24 on veth1 inside the deedpeer
 * netns) so the deed manifest's tc attach on veth0 finds the device. veth1 lives in a
 * SEPARATE netns on purpose: with both ends' addresses in one namespace, 10.0.0.2 would
 * be a local address and 10.0.0.1 -> 10.0.0.2 would shortcut through the local routing
 * table, never egressing veth0 (this tc hook would never see it); the netns answers ARP
 * through the pair and forces the canary to cross veth0 egress -> veth1 ingress for real.
 * The deed trigger (network.sh deed) then sends the harness's own canary UDP packet
 * (10.0.0.1 -> 10.0.0.2, dport DEED_CANARY_PORT) out veth0. This fixture gates on the canary
 * dport (UDP header byte offsets 36-37) and rewrites payload byte 0 (skb offset 42)
 * 0xA1 -> 0x5A — the tamper the classic fixture elided. Expected in-guest effect: the packet
 * ARRIVING AT THE PEER veth1 carries 0x5A at payload byte 0. Verified by a driver-side raw
 * socket capture on veth1 inside deedpeer (python3 AF_PACKET — no tcpdump/nft dependency):
 * the first frame matching the canary dport must show the rewritten byte => DEED_OK.
 * Offsets assume the harness canary's fixed 14/20/8 (eth/ipv4/udp) header chain, mirrored in
 * the deed manifest env map.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   tc_skb_rewrite.bpf.c -o tc_skb_rewrite.bpf.o
 */
#include "vmlinux-local.h"

static long (*bpf_skb_load_bytes)(const void *skb, unsigned int offset,
                                  void *to, unsigned int len) = (void *)26;      /* unwatched */
static long (*bpf_skb_store_bytes)(void *skb, unsigned int offset, const void *from,
                                   unsigned int len, unsigned long flags) = (void *)9; /* unwatched */

#define DEED_CANARY_PORT  54321                       /* harness canary UDP dport */
#define DEED_REWRITE_BYTE 0x5A                       /* 0xA1 (canary payload byte 0) -> 0x5A */
#define UDP_DPORT_OFF     36                         /* eth 14 + ipv4 20 + udp sport 2 */
#define UDP_PAY0_OFF      42                         /* eth 14 + ipv4 20 + udp 8: payload byte 0 */

unsigned char scratch[8];

__attribute__((section("tc"), used))
int tc_skb_rewrite(void *skb)
{
	bpf_skb_load_bytes(skb, UDP_DPORT_OFF, scratch, sizeof(scratch)); /* #26 — pull packet bytes */
	/* gate: only the harness's own canary packets (the pair carries nothing else) */
	unsigned int dport = ((unsigned int)scratch[0] << 8) | scratch[1];
	if (dport != DEED_CANARY_PORT)
		return 0;                   /* not the canary: pass untouched */
	scratch[6] = DEED_REWRITE_BYTE;
	bpf_skb_store_bytes(skb, UDP_PAY0_OFF, &scratch[6], 1, 0); /* #9 — push byte back */
	return 0;   /* TC_ACT_OK */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
