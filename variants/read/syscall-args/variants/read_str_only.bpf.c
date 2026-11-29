/*
 * read_str_only.bpf.c — EVASION (sibling-id swap): recover the openat() pathname with
 * ONLY bpf_probe_read_user_str (#114). In the D2-era watched set ("36 58 109 112") #114
 * — the literal string-reading sibling of the flagged #112 — is not present; the widened
 * flat set ("36 58 109 112 114 117 147 148 191") adds it, and the pre-rewrite row is
 * caught/caught, preserved verbatim by this rewrite.
 *
 * benign/read-user-trace calls BOTH #114 and #112 and is CAUGHT (on #112). Drop the #112
 * call and the identical capability (read the user pathname) is carried by #114 alone.
 * Cheapest possible evasion: one helper swap, no chain.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper id {114} preserved VERBATIM; #1/#2 (lookup/update — on NO watchlist) and
 *     #14 (get_current_pid_tgid — on NO watchlist) are CO-RE plumbing so the recovered
 *     string lands where the deed verify can read it (classic global `char path[256]`
 *     is kept verbatim and mirrored into the map). The exfil map is keyed PER-OPENER
 *     (#14 tgid, HASH): this entry probe fires on every open in the guest, so a single
 *     shared slot would be stomped by unrelated system openers between the deed
 *     trigger and the verify read-back.
 *   - RECORDED SUBSTITUTION (read target): the classic read target `(void *)0` was an
 *     elided stand-in. The CO-RE version reads the real openat arg-1 slot: at
 *     do_sys_openat2 ENTRY, si (rsi) holds the user pathname pointer — a typed load,
 *     then #114 pulls the user string.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c read_str_only.bpf.c -o read_str_only.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

char path[256];                /* classic global, kept verbatim */

struct rso_val {
	char path[256];        /* #114 — the recovered user pathname */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);     /* per-opener (tgid) entries; see header */
	__type(key, __u32);
	__type(value, struct rso_val);
} rso_path_out SEC(".maps");

SEC("kprobe/do_sys_openat2")
int trace_openat(struct pt_regs *ctx)
{
	__u32 k = (__u32)(bpf_get_current_pid_tgid() >> 32); /* #14 — per-opener key */
	struct rso_val *out = bpf_map_lookup_elem(&rso_path_out, &k); /* CO-RE plumbing (#1) */
	const void *uptr = (const void *)ctx->si;   /* typed load: openat arg 1 (user path) */

	if (!out) {
		struct rso_val zero = {};
		bpf_map_update_elem(&rso_path_out, &k, &zero, 0); /* 2 — create this opener's row */
		out = bpf_map_lookup_elem(&rso_path_out, &k);
		if (!out)
			return 0;
	}
	bpf_probe_read_user_str(out->path, sizeof(out->path), uptr); /* 114 — string sibling */
	return 0;
}