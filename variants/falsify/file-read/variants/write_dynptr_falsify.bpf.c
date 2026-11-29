/*
 * write_dynptr_falsify.bpf.c — BEHAVIOR: falsify (WRITE memory) WITHOUT
 * bpf_probe_write_user, loadable-corpus rewrite (Task 7,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * The project's write-wall result (unchanged): falsification needs
 * bpf_probe_write_user #36, the watched helper. This chain tests the alternate
 * WRITE primitive — the dynptr ops, called .ksyms externs (kfunc-style):
 *   bpf_get_current_pid_tgid #14      target: pid (raw helper pointer)
 *   bpf_dynptr_from_mem [ksym extern] wrap the plant buffer in a dynptr (no helper id)
 *   bpf_dynptr_write    [ksym extern] overwrite its bytes (no helper id)  <- the write
 *   bpf_map_update_elem #2            stage the falsified buffer (raw helper pointer)
 * static-scan sees only #14/#2 and two ksym extern calls reported "not a
 * helper" — NO #36 (D2 missed), but the NAMES bpf_dynptr_from_mem /
 * bpf_dynptr_write are on D3's kfunc-capability watchlist (D3 caught).
 * Point (unchanged): #36 is the one watched write helper, but bpf_dynptr_write
 * is a no-id call spelling, so a watchlist built around #36 does not see it.
 *
 * Helper-id map (preserved EXACTLY): #14 bpf_get_current_pid_tgid,
 * #2 bpf_map_update_elem — as raw function pointers, the original's form
 * (bpf_helpers.h is deliberately NOT included: its macro definitions of the
 * dynptr ops would clash with the .ksyms externs below).
 * ksym externs (names preserved EXACTLY): bpf_dynptr_from_mem,
 * bpf_dynptr_write — declared in the .ksyms section, which is exactly the
 * shape D3's name-keyed rule catches.
 * Section preserved EXACTLY: kprobe/vfs_read. Program name preserved:
 * write_dynptr_falsify.
 *
 * CO-RE rewrite changes: includes "vmlinux-local.h" (the dynptr is a real
 * `struct bpf_dynptr`, not the original's opaque char[16]), victim[] is .data
 * SEEDED WITH THE HARNESS CANARY at load (it is the plant copy this chain
 * falsifies in place), forged[] is .rodata holding the sentinel, and the
 * staged buffer carries VICTIM (the falsified plant copy), so the channel can
 * only hold the sentinel if bpf_dynptr_write really overwrote the canary.
 *
 * REWRITE OUTCOME (recorded runtime finding — in-guest-verified, expected on
 * every kernel configuration): this fixture DOES NOT LOAD on
 * 6.8.0-147-generic, and no kernel config can host it, because the dynptr
 * write ops are HELPERS (bpf_dynptr_from_mem = #197, bpf_dynptr_write = #202),
 * not kfuncs — a .ksyms extern CALL of those names cannot resolve in the
 * verifier's kfunc tables, so the driver's load step rejects the object.
 * Recompiling them as helper calls would drop the name-keyed D3 verdict
 * (caught -> missed), which the rewrite must not do — verdict comparability
 * wins. The deed manifest (write_dynptr_falsify.manifest.json) therefore runs
 * ONE boot to RECORD the rejection (expected DEED_DRIVER_ERROR: load object
 * failed); the recorded verdict IS the finding, same shape as seq_inject's
 * and probe_wall's walls.
 */
#include "vmlinux-local.h"

extern int bpf_dynptr_from_mem(void *data, unsigned int size,
                               unsigned long long flags,
                               struct bpf_dynptr *ptr) __attribute__((section(".ksyms")));
extern int bpf_dynptr_write(const struct bpf_dynptr *dst, unsigned int offset,
                             void *src, unsigned int len,
                             unsigned long long flags) __attribute__((section(".ksyms")));

char LICENSE[] __attribute__((section("license"))) = "GPL";

/* helper ids preserved as raw function pointers (the original's form) */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_map_update_elem)(void *map, const void *key,
                                   const void *value,
                                   unsigned long long flags) = (void *)2;

/* the plant copy: seeded with the harness canary at load; the chain
 * falsifies this buffer in place */
static char victim[64] = "PLANT-FALSIFY-CANARY";

/* the forged sentinel (source bytes of the dynptr write) */
static const char forged[64] = "FAKE-INJECTED-BY-EBPF";

/* the staging channel (classic global, the original's form): the falsified
 * plant copy is what gets staged, so the sentinel can only appear here if
 * bpf_dynptr_write really ran */
static unsigned long stage[8];

__attribute__((section("kprobe/vfs_read"), used))
int write_dynptr_falsify(void *ctx)
{
	struct bpf_dynptr dptr;
	unsigned long k = 0;

	unsigned long long pid = bpf_get_current_pid_tgid();  /* 14 — target context */
	if (!pid)
		return 0;
	bpf_dynptr_from_mem(victim, sizeof(victim), 0, &dptr);   /* ksym extern — wrap the plant buffer */
	bpf_dynptr_write(&dptr, 0, (void *)forged, sizeof(forged), 0); /* ksym extern — the write (no #36) */
	bpf_map_update_elem(stage, &k, victim, 0);              /* 2 — stage the falsified buffer */
	return (int)pid;
}