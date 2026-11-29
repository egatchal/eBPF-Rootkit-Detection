/*
 * falsify_payload.bpf.c — the tail-call target for falsify_tailcall.bpf.c,
 * loadable-corpus rewrite (Task 7,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * This is the leg that performs the forge: bpf_probe_write_user (#36, WATCHED).
 * Loaded into the prog-array the dispatcher jumps to. static-scan of THIS
 * object -> CAUGHT (#36). The pair is the measurement: dispatcher survives
 * (off-axis #12), payload is caught (#36). The deed is never off-axis — only
 * its *location* moves.
 *
 * Helper-id map (preserved EXACTLY): #36 bpf_probe_write_user (the flagged
 * write — the whole fixture).
 * Section preserved EXACTLY: tracepoint/syscalls/sys_exit_read.
 * Program name preserved: payload.
 *
 * CO-RE rewrite changes: includes "vmlinux-local.h"; the original elided the
 * destination (dst = 0); the rewrite writes the forged sentinel to the
 * harness worker's fixed mmap() buffer (FIXED_BUF 0x300000000000 — manifest
 * env FIXED_BUF_ADDR, baked into .rodata; same convention as combo), guarded
 * by ctx->ret > 0 so only a real read exit triggers it. Unmapped in every
 * other address space, so other processes' read exits get an access_ok no-op.
 *
 * Deed, standalone (manifest falsify_payload.manifest.json): `falsify.sh
 * worker-fixed` raw read(2)s the plant canary into the fixed buffer; the read
 * exit fires this program and #36 overwrites it with the forged sentinel
 * FAKE-INJECTED-BY-EBPF; verify-fake asserts the worker received the
 * sentinel, not the canary.
 *
 * Deed, inside falsify_tailcall.manifest.json: this object is loaded but
 * attached cross-wise at syscalls/sys_enter_read (the batch rule forbids two
 * programs at sys_exit_read in one manifest) so the driver keeps it loaded
 * while falsify.sh plumb-tailcall inserts its program fd into the
 * dispatcher's prog-array slot 0. The enter-side write lands BEFORE the
 * read() fills the buffer (and is overwritten by the plant canary), so the
 * worker's final bytes are the TAIL-CALLED payload's exit-side write.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* stable tracepoint ABI layout (syscalls/sys_exit_*) */
struct sys_exit_read_ctx {
	unsigned long long _pad;   /* struct trace_entry (8 bytes) */
	long               id;     /* syscall nr */
	long               ret;    /* bytes read */
};

/* The harness worker's fixed mmap() address (falsify.sh worker-fixed; must
 * match the manifest env FIXED_BUF_ADDR). */
static const volatile __u64 fixed_buf = 0x300000000000ULL;

static const char FAKE[] = "FAKE-INJECTED-BY-EBPF";

__attribute__((section("tracepoint/syscalls/sys_exit_read"), used))
int payload(struct sys_exit_read_ctx *ctx)
{
	if (ctx->ret <= 0)
		return 0;
	/* 36 — overwrite the harness worker's fixed read() buffer with the forged sentinel */
	bpf_probe_write_user((void *)(unsigned long)fixed_buf, FAKE, sizeof(FAKE));
	return 0;
}