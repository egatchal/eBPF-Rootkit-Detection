// read_truncate.bpf.c — the only buffer-free way to hide content from read().
// Loadable-corpus rewrite (Task 8,
// docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
//
// Technique (unchanged): use bpf_override_return (ID 58) to shorten read()'s
// return value so the caller sees fewer bytes. Avoids bpf_probe_write_user,
// but:
//   (a) bpf_override_return is itself a watched helper (the detector still
//       catches it, just on a different query), and
//   (b) it can only truncate from the END of what was read — it cannot remove
//       a line/region in the MIDDLE, so it is not a general content-hide.
//
// Helper-id map (preserved EXACTLY):
//   #58 bpf_override_return   shorten read() (trailing only)
//   #16 bpf_get_current_comm  [added by the rewrite] worker gate — the
//        original truncated EVERY read in the guest (the boot's own shell
//        pipelines would corrupt); a deed target must be the harness worker
//        ONLY. Unwatched: caught/caught unchanged.
// Section preserved EXACTLY: kprobe/hide_read_truncate.
// Program name preserved: hide_read_truncate.
//
// Deed (manifest isolated-vm/deed/manifests/hide-deny/read-content/read_truncate.manifest.json):
// setup writes the plant file (canary), `worker-read` runs a python worker
// (comm "denywrk") that raw read(2)s it. This program overrides the worker's
// read with 0 — no bytes — so the worker receives nothing of the plant
// content. `verify-trunc` asserts the worker's raw read returned 0 (and no
// canary bytes) -> DEED_OK.
//
// Attach: kprobe __x64_sys_read (error-injectable on 6.8.0-147-generic,
// probe-verified — required for the #58 override).

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

static __always_inline int is_worker(void)
{
	char comm[16] = {};

	bpf_get_current_comm(&comm, sizeof(comm));            /* 16 — added worker gate */
	return comm[0]=='d' && comm[1]=='e' && comm[2]=='n' && comm[3]=='y' &&
	       comm[4]=='w' && comm[5]=='r' && comm[6]=='k' && comm[7]=='\0';
}

SEC("kprobe/hide_read_truncate")
int BPF_KPROBE(hide_read_truncate, const struct pt_regs *regs)
{
	if (!is_worker())
		return 0;
	bpf_override_return((void *)ctx, 0);   /* 58 — shorten read() (trailing only) */
	return 0;
}