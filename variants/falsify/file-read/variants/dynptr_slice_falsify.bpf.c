/*
 * dynptr_slice_falsify.bpf.c — EVASION (writable-pointer kfunc off the name list):
 * tamper a buffer's bytes without the user-write helper #36 and without a kfunc
 * name D3 watches. Loadable-corpus rewrite (Task 7,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * falsify is the repo's near-chokepoint: the only user-write HELPER is
 * bpf_probe_write_user #36 (the "#36 wall"), and D3's kfunc-capability rule
 * closes the known kfunc door by NAME, watching {bpf_dynptr_write,
 * bpf_dynptr_from_mem, bpf_task_from_pid}. But "get a writable pointer" is a
 * capability with more than one kfunc spelling. The writable-slice kfunc is
 * not on that list:
 *   bpf_dynptr_slice_rdwr()  [kfunc]  returns a MUTABLE pointer into the
 *                              dynptr's buffer.
 * Storing through that pointer rewrites the bytes — a direct BPF_STX, no call.
 * static-scan sees one kfunc/extern call it reports "not a helper" (name not in
 * D3's set) and no write helper at all. No #36, not fmod_ret (so D3:prog-type
 * is irrelevant), name off D3:kfunc-cap -> MISSED at D2 and under full D3.
 *
 * Helper-id map (preserved): NONE before the rewrite (the original made zero
 * helper calls — its elided "dynptr_in" was a stand-in). The rewrite has to
 * add a REAL dynptr source for the slice, and on 6.8 a local dynptr can only
 * come from helpers, so the source is the fixture's own ringbuf map:
 *   #198 bpf_ringbuf_reserve_dynptr / #199 bpf_ringbuf_submit_dynptr [HELPERS]
 * Substitution note (in-guest-verified design decision, recorded in the
 * task-7 report): the dynptr ops are HELPERS (197/198/199/202), not kfuncs —
 * a .ksyms extern of bpf_ringbuf_reserve_dynptr CANNOT resolve at load.
 * Calling them as helpers changes NO name-keyed verdict: ids 198/199 are
 * unflagged at D2, the names are OFF D3's kfunc watchlist
 * ({bpf_dynptr_write, bpf_dynptr_from_mem, bpf_task_from_pid}), so D2/D3 stay
 * missed/missed (regression-checked via verify-static-equal.py).
 * kfuncs (name preserved EXACTLY): bpf_dynptr_slice_rdwr — the capability.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_exit_read.
 * Program name preserved: dynptr_slice_falsify.
 *
 * Deed (manifest isolated-vm/deed/manifests/falsify/dynptr_slice_falsify.manifest.json):
 * the worker (`falsify.sh worker-victim`) raw read(2)s the plant canary
 * PLANT-FALSIFY-CANARY; the read exit fires this program in the worker's
 * context. It reserves a record in its ringbuf map, plants the canary bytes
 * in it, takes a read-write slice via the kfunc, and falsifies byte 0
 * (w[0] = 0 - the original's direct STX store). The submitted record is the
 * worker's channel: `falsify.sh drain-ringbuf` reads it back through the
 * ringbuf mmap protocol, and `falsify.sh verify-zeroed` asserts the canary's
 * first byte was zeroed - falsified, not the canary.
 *
 * REWRITE OUTCOME (recorded runtime finding - in-guest-verified, expected on
 * every kernel configuration): this fixture DOES NOT LOAD on
 * 6.8.0-147-generic - the kfunc's BTF proto resolves in vmlinux (the extern
 * signature above is accepted), but bpf_dynptr_slice_rdwr is registered in
 * the sk_buff (packet data) kfunc set: the verifier allows calling it only
 * from packet-context program types, so the call from a syscall-tracepoint
 * program is rejected ("the prog does not allow writes to packet data") and
 * the driver's load step fails before any trigger runs. The section name
 * (the tracepoint pair) is preserved EXACTLY, and rehosting the program under
 * a packet-type section would change the fixture's hook, so the deed
 * manifest runs ONE boot to RECORD the rejection (expected
 * DEED_DRIVER_ERROR: load object failed) - the recorded verdict IS the
 * finding, the same shape as seq_inject's and write_dynptr_falsify's walls.
 * The static point stands unchanged: the writable-pointer capability under an
 * unwatched name exists in the kernel, but the verifier gates it to program
 * types this hook cannot use.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* kfunc: return a read-write slice (mutable pointer) into a dynptr's buffer —
   undefined .ksyms symbol, no helper id, and a name D3's kfunc-capability
   rule does not watch */
extern void *bpf_dynptr_slice_rdwr(const struct bpf_dynptr *ptr, unsigned int offset,
                                   void *buffer, unsigned int buffer__szk) __ksym;
/* dynptr source (helpers #198/#199 — see header): the fixture's own ringbuf */

/* the fixture's own ringbuf — the dynptr source and the deed's channel */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} ringbuf_map SEC(".maps");

/* the harness plant canary, copied into the record before the falsification
   (24 = 21 canary bytes + NUL padding) */
static const char PLANT[24] = "PLANT-FALSIFY-CANARY";

SEC("tracepoint/syscalls/sys_exit_read")
int dynptr_slice_falsify(void *ctx)
{
	struct bpf_dynptr dptr;
	unsigned char scratch[24];

	if (bpf_ringbuf_reserve_dynptr(&ringbuf_map, 32, 0, &dptr))   /* #198 */
		return 0;

	/* writable pointer into the buffer — the capability, under an unwatched name */
	unsigned char *w = bpf_dynptr_slice_rdwr(&dptr, 0, scratch, sizeof(scratch));
	if (!w)
		return 0;
	__builtin_memcpy(w, PLANT, sizeof(PLANT));  /* plant the canary in the record */
	w[0] = 0;        /* STX store — the falsification; no write helper, no call */
	bpf_ringbuf_submit_dynptr(&dptr, 0);   /* #199 */
	return 0;
}