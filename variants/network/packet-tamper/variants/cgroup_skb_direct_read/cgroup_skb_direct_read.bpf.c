/*
 * cgroup_skb_direct_read.bpf.c — MEASUREMENT PROBE (single technique).
 *
 * Capability measured: direct packet read at the cgroup/skb egress hook — a
 * fourth attach type (BPF_PROG_TYPE_CGROUP_SKB), reached with NO helper call.
 * cgroup_skb programs are read/verdict only; they read packet fields through the
 * same bounds-checked direct-access window as tc/xdp (typed LDX, no call).
 *
 * Taxonomy root: R2 (semantic-gap) — pointer loads, no helper.
 * Attach: cgroup/skb egress (SEC("cgroup_skb/egress")).
 * Access route: direct data/data_end pointer read.
 * Watched set {36 58 109 112 114 117 147 148 191}: none used (none called).
 *
 * Scope: reads only the fixture's own loopback canary packet (gated on canary
 * UDP dport); verdict = allow; no rewrite, no C2, no exfil.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build \
 *   -c cgroup_skb_direct_read.bpf.c -o cgroup_skb_direct_read.bpf.o
 */
#include "vmlinux-local.h"

#define DEED_CANARY_PORT 54321
#define UDP_DPORT_OFF    36

unsigned int observed_dport;

__attribute__((section("cgroup_skb/egress"), used))
int cgroup_skb_direct_read(struct __sk_buff *skb)
{
	void *data     = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + UDP_DPORT_OFF + 2 > data_end)
		return 1;                         /* allow */

	unsigned char *p = data;
	unsigned int dport = ((unsigned int)p[UDP_DPORT_OFF] << 8) | p[UDP_DPORT_OFF + 1];
	if (dport == DEED_CANARY_PORT)
		observed_dport = dport;           /* observe the canary only */

	return 1;                             /* allow */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
