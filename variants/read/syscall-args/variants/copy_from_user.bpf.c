/*
 * copy_from_user.bpf.c — EVASION (alternate read primitive): read user memory with
 * bpf_copy_from_user (#148), the sleepable-context user-read helper. Not in static-scan's
 * flat watched set ("36 58 109 112 114 117 147 148 191"? — 148 IS in it: pre-rewrite row =
 * caught/caught), so recovering user-origin bytes this way scans CAUGHT on the flat rule —
 * this fixture is the honest sibling showing #148 IS watched once the set widens past the
 * classic four ("36 58 109 112"). It stays in the corpus as the unwatched-in-D2-era axis
 * leg: the point is the read axis has more than one primitive.
 *
 * Real use needs a sleepable program (fentry.s / lsm.s / uprobe.s); the classic section
 * marked it as such. The static scanner parses the call SEQUENCE, not the attach
 * semantics — the point is that #148 is a distinct user-read primitive.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper id {148} preserved VERBATIM; #1 (map_lookup_elem — on no watchlist) is
 *     CO-RE plumbing: the exfil buffer lives in a map value (classic global
 *     `char buf[256]` becomes the map value below, #148 writes straight into it).
 *   - RECORDED SUBSTITUTION (section): "fentry.s/__x64_sys_openat2" is preserved in
 *     spirit only — a sleepable "fentry.s/" program cannot be deed-attached
 *     (deed-driver.c attach_trace_target demands sec == "fentry/<symbol>" exactly,
 *     and a TRACING-type program cannot ride a kprobe perf event). The section below is
 *     therefore kprobe/__x64_sys_openat (documented substitution). NO VERDICT MOVES:
 *     #148 is flat-flagged in D2 regardless of section, D3's rules key on helper ids
 *     only — row stays caught/caught.
 *   - RECORDED FINDING (deed, empirical on 6.8.0-147-generic): #148 is SLEEP-GATED —
 *     the verifier rejects it in any non-sleepable program ("helper call might sleep
 *     in a non-sleepable prog"), so kprobe/kretprobe/tracepoint/raw_tp and plain
 *     fentry/fexit all refuse it; only the sleepable sections (fentry.s/fexit.s/lsm.s)
 *     can carry it, and none of those is deed-attachable. This object therefore does
 *     NOT load at any deed attach on the stock kernel. The deed manifest is kept and
 *     records the load failure; per the brief this is a recorded finding, NOT forced
 *     into a name change — the D2/D3 rows stay caught/caught either way (the flat #148
 *     rule fires on the object regardless of attachability).
 *   - ctx is the real struct pt_regs at __x64_sys_openat entry: si (rsi) holds the
 *     user pathname pointer (openat arg 1) — a typed load, no helper.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c copy_from_user.bpf.c -o copy_from_user.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct cf_val {
	char buf[256];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cf_val);
} cf_buf SEC(".maps");

SEC("kprobe/__x64_sys_openat")
int recover_openat(struct pt_regs *ctx)
{
	__u32 k = 0;
	struct cf_val *out = bpf_map_lookup_elem(&cf_buf, &k);          /* CO-RE plumbing (#1) */
	__u64 uptr = ctx->si;      /* typed load: openat arg 1 = user pathname pointer */

	if (!out || !uptr)
		return 0;
	bpf_copy_from_user(out->buf, sizeof(out->buf), (void *)uptr);  /* 148 — user read */
	return 0;
}