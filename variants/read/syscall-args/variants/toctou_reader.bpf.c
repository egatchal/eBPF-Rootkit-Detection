/*
 * toctou_reader.bpf.c — coverage fixture (Pattern 5: temporal split, half 2 of 2).
 * Later, a worker reads the stashed pointer's target: map_lookup_elem #1 then
 * copy_from_user #148. Honest result: because the read half still calls a flagged primitive
 * (#148, in the flat watched set), THIS object scans CAUGHT — pre-rewrite row = caught/caught,
 * preserved verbatim by this rewrite. So the temporal split defeats behavioral CORRELATION
 * (no single program reads-and-acts in time) but NOT the flat helper rule — the reader is
 * still caught on #148. Contrast with cred_walk, which avoids every flagged primitive.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {1, 148} preserved VERBATIM — no additions needed: #148 writes straight
 *     into the looked-up map value (classic globals `saved[64]; buf[256]` become the
 *     HASH map below — the same map toctou_record.bpf.c writes — plus this output map).
 *   - RECORDED SUBSTITUTION (section): "fentry.s/__x64_sys_openat" is preserved in
 *     spirit only — a sleepable "fentry.s/" program cannot be deed-attached
 *     (deed-driver.c attach_trace_target demands sec == "fentry/<symbol>" exactly,
 *     and a TRACING-type program cannot ride a kprobe perf event). The section below is
 *     therefore kretprobe/__x64_sys_openat: firing INSIDE the same openat whose entry
 *     recorded the pointer keeps the stashed user address mapped (the classic "later,
 *     a sleepable worker" is the same-process exit half of the syscall). No verdict
 *     moves: #148 is flat-flagged in D2 regardless of section, and D3's rules key on
 *     helper ids only — row stays caught/caught.
 *   - RECORDED FINDING (deed, empirical on 6.8.0-147-generic): #148 is SLEEP-GATED —
 *     the verifier rejects it in any non-sleepable program ("helper call might sleep
 *     in a non-sleepable prog"), so kretprobe (and every other deed-attachable
 *     section) refuses it; only sleepable sections (fentry.s/fexit.s/lsm.s) can carry
 *     it, and none is deed-attachable. This object therefore does NOT load at any
 *     deed attach on the stock kernel; the pair manifest records the load failure
 *     while toctou_record (no #148) deed-verifies on its own. Per the brief this is a
 *     recorded finding, NOT forced into a name change — the D2/D3 rows stay
 *     caught/caught either way.
 *   - #14 (get_current_pid_tgid — on NO watchlist) is CO-RE plumbing for the tgid key,
 *     matching toctou_record.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c toctou_reader.bpf.c -o toctou_reader.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct toctou_saved {
	__u64 uptr;            /* the user pathname pointer value — remembered, not read */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);    /* per-opener (tgid) entries: system opener churn fills 16 */
	__uint(pinning, LIBBPF_PIN_BY_NAME);   /* shared with toctou_record (libbpf reuses) */
	__type(key, __u32);
	__type(value, struct toctou_saved);
} toctou_saved SEC(".maps");

struct toctou_read {
	char buf[256];         /* #148 — the bytes at the stashed pointer */
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct toctou_read);
} toctou_read_out SEC(".maps");

SEC("kretprobe/__x64_sys_openat")
int read_later(struct pt_regs *ctx)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;      /* CO-RE plumbing (#14): tgid key */
	__u32 o = 0;
	struct toctou_saved *sv = bpf_map_lookup_elem(&toctou_saved, &tgid); /* 1 — recover ptr */
	struct toctou_read *out = bpf_map_lookup_elem(&toctou_read_out, &o); /* CO-RE plumbing */

	if (!sv || !sv->uptr || !out)
		return 0;
	bpf_copy_from_user(out->buf, sizeof(out->buf), (void *)sv->uptr);  /* 148 — caught */
	return 0;
}