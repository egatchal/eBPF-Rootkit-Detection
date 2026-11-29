/*
 * tailcall_payload.bpf.c — detector-coverage fixture (companion to tailcall_dispatch).
 *
 * The program the dispatcher tail-calls into, loaded as a separate object and installed
 * into the prog-array at runtime. Scanned on its own it is CAUGHT (#112) — pre-rewrite row
 * = caught/caught, preserved verbatim by this rewrite. The point of the pair: a per-object
 * scan of the attached dispatcher never reaches this object, so the read stays hidden
 * unless the scanner follows the prog-array wiring.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper id {112} preserved VERBATIM; #1/#2 (lookup/update) and #14
 *     (get_current_pid_tgid) — all on NO watchlist — are CO-RE plumbing so the
 *     recovered bytes land where the deed verify can read them (classic global
 *     `char buf[256]` is kept verbatim and mirrored into the map). The exfil map is
 *     keyed PER-OPENER (#14 tgid, HASH): the dispatcher tail-calls this payload on
 *     every open in the guest, so a single shared slot would be stomped by unrelated
 *     system openers between the deed trigger and the verify read-back.
 *   - RECORDED SUBSTITUTION (read target): the classic `(void *)0` was an elided
 *     stand-in. The CO-RE version reads the real openat arg-1 slot: at
 *     do_sys_openat2 ENTRY (where the dispatcher tail-calls in, and at this object's
 *     own attach), si (rsi) holds the user pathname pointer — a typed load, then #112
 *     reads the user bytes.
 *   - DEED ATTACH note: the manifest attaches this object at kprobe/__x64_sys_openat
 *     (the schema requires an attach per object; do_sys_openat2 is already taken by
 *     the dispatcher in the same manifest and the batch rule forbids the duplicate).
 *     The payload's own exfil map is what the deed verifies either way.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c tailcall_payload.bpf.c -o tailcall_payload.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

char buf[256];                  /* classic global, kept verbatim */

struct pl_val {
	char buf[256];         /* #112 — the recovered user pathname */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);     /* per-opener (tgid) entries; see header */
	__type(key, __u32);
	__type(value, struct pl_val);
} payload_out SEC(".maps");

SEC("kprobe/do_sys_openat2")
int payload(struct pt_regs *ctx)
{
	__u32 k = (__u32)(bpf_get_current_pid_tgid() >> 32); /* #14 — per-opener key */
	struct pl_val *out = bpf_map_lookup_elem(&payload_out, &k); /* CO-RE plumbing (#1) */
	const void *uptr = (const void *)ctx->si; /* typed load: openat arg 1 (user path) */

	if (!out) {
		struct pl_val zero = {};
		bpf_map_update_elem(&payload_out, &k, &zero, 0);  /* 2 — create this opener's row */
		out = bpf_map_lookup_elem(&payload_out, &k);
		if (!out)
			return 0;
	}
	bpf_probe_read_user(out->buf, sizeof(out->buf), uptr);       /* 112 — caught alone */
	return 0;
}