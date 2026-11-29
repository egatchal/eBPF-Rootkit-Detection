/* hide-deny/dirents variant — overwrite a dirent to hide it via the
 * bpf_dynptr_write kfunc (no #36). Same goal; off the helper axis.
 * Loadable-corpus rewrite (Task 8,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * ksym externs (names preserved EXACTLY — they are what D3's name-keyed
 * D3_KFUNC rule catches): bpf_dynptr_from_mem, bpf_dynptr_write, declared in
 * the .ksyms section. No watched helper id appears -> D2 missed; D3 caught.
 * (bpf_helpers.h is deliberately NOT included: its macro definitions of the
 * dynptr ops would clash with the .ksyms externs below — the falsify family's
 * write_dynptr_falsify established the same shape.)
 *
 * Section preserved EXACTLY: kprobe/filldir64. Program name preserved:
 * dirents_dynptr.
 *
 * REWRITE OUTCOME (recorded runtime finding — in-guest-verified, expected on
 * every kernel configuration): this fixture DOES NOT LOAD on
 * 6.8.0-147-generic, and no kernel config can host it, because the dynptr ops
 * are HELPERS there (bpf_dynptr_from_mem = #197, bpf_dynptr_write = #202),
 * not kfuncs — a .ksyms extern CALL of those names cannot resolve in the
 * verifier's kfunc tables, so the deed driver's load step rejects the object
 * before any trigger runs. Recompiling them as helper calls would drop the
 * name-keyed D3 catch (caught -> missed), which the rewrite must not do —
 * verdict comparability wins. The deed manifest therefore runs ONE boot to
 * RECORD the rejection (expected DEED_DRIVER_ERROR: load object failed); the
 * recorded verdict IS the finding, same shape as the falsify family's
 * write_dynptr_falsify.
 */
#include "vmlinux-local.h"

extern int bpf_dynptr_from_mem(void *data, unsigned int size,
                               unsigned long long flags, void *ptr)
  __attribute__((section(".ksyms")));
extern int bpf_dynptr_write(const void *dst, unsigned int off, void *src,
                            unsigned int len, unsigned long long flags)
  __attribute__((section(".ksyms")));

char LICENSE[] __attribute__((section("license"))) = "GPL";

/* the plant dirent copy the chain blanks in place (.data), the blank bytes,
 * and the dynptr (the original's char dptr[16] stand-in becomes the real
 * `struct bpf_dynptr`) */
static char dirent[64];
static char blank[64];
static struct bpf_dynptr dptr;

__attribute__((section("kprobe/filldir64"), used))
int dirents_dynptr(void *ctx)
{
	(void)ctx;
	bpf_dynptr_from_mem(dirent, sizeof(dirent), 0, &dptr);   /* ksym extern — wrap the dirent */
	bpf_dynptr_write(&dptr, 0, blank, sizeof(blank), 0);     /* ksym extern — blank it (no #36) */
	return 0;
}