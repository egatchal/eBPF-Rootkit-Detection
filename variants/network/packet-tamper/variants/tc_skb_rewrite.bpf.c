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
 * Static-analysis fixture: the actual tamper (what bytes, which offset, any trigger match) is
 * ELIDED — this models only the unwatched load/store CALL pair that the scanner cannot see, not
 * a working packet backdoor. Not built to load/run. Classic-eBPF style (no vmlinux.h).
 * Build: clang -O2 -g -target bpf -c tc_skb_rewrite.bpf.c -o tc_skb_rewrite.bpf.o
 */
static long (*bpf_skb_load_bytes)(const void *skb, unsigned int offset,
                                  void *to, unsigned int len) = (void *)26;      /* unwatched */
static long (*bpf_skb_store_bytes)(void *skb, unsigned int offset, const void *from,
                                   unsigned int len, unsigned long flags) = (void *)9; /* unwatched */

unsigned char scratch[4];

__attribute__((section("tc"), used))
int tc_skb_rewrite(void *skb)
{
	bpf_skb_load_bytes(skb, 0, scratch, sizeof(scratch));    /* #26 — pull packet bytes */
	/* tamper elided — the call pair, not the manipulation, is what the scanner misses */
	bpf_skb_store_bytes(skb, 0, scratch, sizeof(scratch), 0); /* #9 — push bytes back */
	return 0;   /* TC_ACT_OK */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
