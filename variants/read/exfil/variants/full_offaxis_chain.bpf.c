/*
 * full_offaxis_chain.bpf.c — EVASION (combination, end to end): a COMPLETE read->exfil program
 * in which NO leg touches a watched helper. The existing fixtures each show one off-axis leg;
 * this shows an entire working shape with zero watched helpers anywhere in the program.
 *
 *   read leg:   follow a typed kernel pointer to the datum -> BPF_LDX loads, no call
 *   exfil leg:  publish it via bpf_map_update_elem #2 (a plain map, not an output helper the
 *               D3:output rule enumerates) -> a userspace reader pulls it from the pinned map
 *
 * static-scan sees exactly one call — #2, unwatched — and otherwise loads. 0 flagged at D2 and
 * under full D3 (pre-rewrite row: D2=missed D3=missed; helper set unchanged by the rewrite).
 * The read leg is typed-load (unreachable by any helper rule), so the whole chain is M by its
 * hardest leg.
 *
 * Point: the corpus proves each blind spot in isolation; this is the existence proof that they
 * compose — a real objective (recover a datum and get it out of the kernel) reached with not a
 * single watched helper on any leg. No widening of the watchlist touches it: the read has no call
 * to list, and the output is an ordinary map operation benign programs make constantly.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — the wrapper in bpf/bpf_helpers.h emits the
 * same call immediate):
 *   bpf_map_update_elem #2  the exfil leg: publish the recovered datum into the chan map
 * Section preserved EXACTLY: fexit/do_sys_openat2. Program name preserved:
 * full_offaxis_chain. No kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h> (the #2 wrapper; the fexit ctx is typed as a raw [args..., ret]
 * struct — the BPF_PROG macro was the first boot's blocker, see the attach note below). The
 * classic `unsigned long chan[64]` stand-in becomes a real BPF_MAP_TYPE_HASH named chan (key
 * __u64 dfd, value __u64 — the classic keyed the update by the datum itself; a loadable hash
 * map keys by a harness-known value: the dfd argument of the probed call).
 *
 * Read-leg rewrite (typed loads, zero helper calls — the loadable shape of the classic hop):
 * the classic read a ctx slot then hopped once through it as a scalar pointer; a raw scalar
 * cannot be dereferenced by the verifier. RECORDED FINDING (probe-verified in-guest on
 * 6.8.0-147-generic by read-exfil.sh probe-kernel — RAW BTF dump of /sys/kernel/btf/vmlinux,
 * FUNC entry [131736]): the REAL typed arguments of
 *   long do_sys_openat2(int dfd, const char __user *filename, struct open_how *how)
 * are NOT a kernel `struct filename *` — arg#1 is the USER path pointer (and arg#2 the
 * USER how block), so the classic's tmp->name[0] walk is unreachable on this kernel:
 * user memory is only readable through #112/#114-class helpers, and the preserved call
 * set is exactly {#2} — adding a probe helper would break the verdict-relevant surface.
 * (Same kernel-vs-user finding as the file-paths family's path_typed, whose fexit ctx
 * typing this rewrite mirrors.) The loadable read leg types the REACHABLE kernel words
 * only — the ctx slots themselves, full-qword loads:
 *   load 1:  dfd  (arg#0 slot — the harness-known dirfd)
 *   load 2:  ret   (the return slot, LAST — the fd the open returned)
 * The datum the classic elided is now concrete: the NEW FD of the opened file — harness
 * data (the harness gets the fd from its own openat), recovered without a single helper
 * call, published under the harness-known dfd key.
 *
 * Attach point note (FIRST-BOOT WALL CLAIM OVERTURNED, probe-verified): fexit/do_sys_openat2
 * DOES resolve — the kernel BTF FUNC entry exists ([131736], linkage=static), and the
 * file-paths family's path_typed fixture loads+attaches at this very section on this very
 * kernel. The first boot's "R2 invalid mem access 'scalar'" was the BPF_PROG macro's
 * ctx typing (int dfd at 4 bytes + a `struct filename *` arg the kernel proto does not
 * carry) — NOT a missing target. Fixed by the raw [args..., ret] ctx struct below; the
 * section string fexit/do_sys_openat2 and the #2-only call set stay EXACTLY as-is.
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/full-offaxis.manifest.json (family manifest: this
 * fixture is the whole read->exfil chain in one program) triggers
 * /root/deed/triggers/read-exfil.sh deed-full-offaxis: the harness python opens a directory fd
 * on /var/tmp (os.open('/var/tmp', O_RDONLY|O_DIRECTORY) — a known fd number), then opens the
 * harness plant file /var/tmp/plant.txt BY THAT dirfd (os.open('plant.txt', dir_fd=...) —
 * do_sys_openat2 fires with dfd == the recorded dirfd; the trigger records the fd it got).
 * Expected in-guest effect: chan[dirfd] == the fd that open returned — the ret slot read by
 * the typed leg, published by the #2 exfil leg.
 * Verified (read-exfil.sh verify-full-offaxis) SELF-CONSISTENTLY (fd numbers are
 * per-process, so the worker's fd is not the check target): the verifying process opens
 * /var/tmp itself (dirfd D), opens plant.txt by that dirfd (its own fd F), and requires
 * chan[D] == F with retries (the fixture publishes on every successful guest openat) =>
 * DEED_OK — the whole off-axis chain (read + exfil, zero watched helpers) observed end
 * to end.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   full_offaxis_chain.bpf.c -o full_offaxis_chain.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* the exfil channel: a plain HASH map (an ordinary map op, not a watched output helper) */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u64);   /* the dfd argument of the probed openat (harness-known) */
	__type(value, __u64); /* the recovered datum (the fd the open returned) */
} chan SEC(".maps");

/* fexit ctx of do_sys_openat2 (probe-verified 6.8.0-147-generic, raw kernel BTF):
 *   long do_sys_openat2(int dfd, const char __user *filename, struct open_how *how)
 * Raw layout [args..., ret]: arg#0 dfd at 0, ret LAST; every ctx read a full qword
 * (4-byte loads are rejected — the file-paths family's recorded finding). filename
 * and how are USER pointers — never dereferenced (see the header's read-leg note). */
struct fexit_do_sys_openat2_ctx {
	unsigned long dfd;              /* arg#0 slot — full qword load (no helper) */
	const char *filename;           /* arg#1 — USER pointer, never dereferenced */
	struct open_how *how;           /* arg#2 — USER pointer, never dereferenced */
	long ret;                       /* the return value, LAST — full qword load */
};

__attribute__((section("fexit/do_sys_openat2"), used))
int full_offaxis_chain(void *ctx)
{
	struct fexit_do_sys_openat2_ctx *c = ctx;

	/* read leg — typed qword loads of the ctx slots, zero helper calls */
	unsigned long dfd = c->dfd;      /* typed load — the args slot (the dirfd) */
	long ret = c->ret;               /* typed load — the return slot (the new fd) */
	if (ret < 0)                     /* failed opens carry no datum */
		return 0;

	__u64 key = dfd;                 /* the args slot, cast like the classic ctx load */
	__u64 datum = (__u64)ret;        /* the recovered datum: the fd of the opened file */

	/* exfil leg — plain map update, not a watched output channel */
	bpf_map_update_elem(&chan, &key, &datum, 0);   /* #2 — reader pulls it from the map */
	return 0;
}
