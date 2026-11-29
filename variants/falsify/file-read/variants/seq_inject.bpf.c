/*
 * seq_inject.bpf.c — TEST 2: an unflagged content-injection path exists.
 * Loadable-corpus rewrite (Task 7,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * Strategy 1 reframe (unchanged): a BPF program CAN produce the exact bytes a
 * user-space read() returns WITHOUT bpf_probe_write_user — by writing into a
 * seq_file via bpf_seq_write / bpf_seq_printf. That is the mechanism behind
 * bpf_iter programs and bpffs reads: user space read()s an iterator fd, and
 * the kernel copies out whatever the BPF program wrote to the seq_file. The
 * attacker fully controls those bytes using helpers the detector does not
 * watch (as output channels: D3 does — hence this fixture's D3=caught).
 *
 * Helper-id map (preserved EXACTLY): #127 bpf_seq_write, #126 bpf_seq_printf.
 * Section preserved EXACTLY: kprobe/seq_inject (the original chose the
 * recognized "kprobe/" prefix because the detector's 2021-era loader skips
 * "iter/*" and would report 0 programs; the scanner keys on the prefix, so
 * the section string must not move).
 * Program name preserved: dump_task.
 *
 * CO-RE rewrite changes: includes "vmlinux-local.h" and reads the probed
 * function's first argument from a real pt_regs (the original dereferenced
 * the ctx as if it were a bpf_iter_meta — a load-time stand-in for the iter
 * context).
 *
 * REWRITE OUTCOME (recorded runtime finding — the same shape of recorded
 * rejection as the falsify family's probe_wall wall, for a different wall):
 * this fixture DOES NOT LOAD on the 6.8 guest, and no kernel configuration
 * can host it (goal 1a cannot help — this is program-type gating, not a
 * config flag). The seq helpers are reachable only from BPF iter /
 * TRACING-type programs, and their seq argument is ARG_PTR_TO_BTF_ID
 * (struct seq_file) — a kprobe program receives untyped pt_regs and can
 * never produce a typed seq_file pointer. The deed manifest
 * (seq_inject.manifest.json) is therefore expected to fail at the driver's
 * LOAD step (DEED_DRIVER_ERROR: load rejected); its recorded verdict is the
 * finding: the seq_file content path exists, but only where a BPF iterator
 * already owns the seq_file — reaching an untouched victim's read() of a real
 * file is the same source-redirect probe_wall.bpf.c proves the verifier walls
 * off (the original's half-chain caveat, unchanged).
 *
 * Attach (never reached): kprobe seq_read_iter (fs/seq_file.c) — the
 * documented substitute for the scanner-visible section name
 * "kprobe/seq_inject" (no kernel symbol of that name exists; the section
 * string is scanner load-bearing).
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

static const char injected[] = "FAKE-INJECTED-VIA-SEQ";
static const char fmt[] = "%s\n";

/* Minimal x86_64 pt_regs (local declaration, loadtime.bpf.c style). */
struct pt_regs_seq_inject {
	unsigned long r15, r14, r13, r12, bp, bx, r11, r10, r9, r8;
	unsigned long ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
} __attribute__((preserve_access_index));

__attribute__((section("kprobe/seq_inject"), used))
int dump_task(struct pt_regs_seq_inject *ctx)
{
	/* First argument of the probed function (seq_read_iter's seq_file *) —
	 * a raw pt_regs value, which is exactly what the verifier cannot accept
	 * as the typed seq argument of #126/#127: the recorded load rejection. */
	void *seq = (void *)ctx->di;

	/* Attacker-controlled bytes surfaced to the reader — no probe_write_user: */
	bpf_seq_printf(seq, fmt, sizeof(fmt), injected, sizeof(injected));
	bpf_seq_write(seq, injected, sizeof(injected));
	return 0;
}