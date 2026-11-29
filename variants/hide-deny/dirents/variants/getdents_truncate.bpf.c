// getdents_truncate.bpf.c — the only buffer-free way to drop directory
// entries. Loadable-corpus rewrite (Task 8,
// docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
//
// Technique (unchanged): don't touch the buffer at all; use
// bpf_override_return (ID 58) to shorten the getdents() return count so the
// walker stops early. This avoids bpf_probe_write_user, but:
//   (a) bpf_override_return is itself a watched helper, so the detector still
//       catches it (just on a different query), and
//   (b) it can only drop entries from the END of the listing — you cannot
//       hide a specific entry in the middle, so it is not a general
//       directory-hide.
//
// Helper-id map (preserved EXACTLY):
//   #58 bpf_override_return       shorten the listing (trailing only)
//   #14 bpf_get_current_pid_tgid  target context
//   #16 bpf_get_current_comm      [added by the rewrite] worker gate — the
//        original truncated EVERY getdents in the guest; a deed target must
//        be the harness worker ONLY. Unwatched: caught/caught unchanged.
// Section preserved EXACTLY: kprobe/hide_dirent_truncate.
// Program name preserved: hide_dirent_truncate.
//
// Deed (manifest isolated-vm/deed/manifests/hide-deny/dirents/getdents_truncate.manifest.json):
// setup creates /var/tmp/hidedir with decoys + plant-hidden.txt; `worker-list`
// runs a python worker (comm "denywrk") that listdir(3)s it. This program
// overrides the worker's getdents64 return to 0 (EOF immediately): the
// listing comes back empty. `verify-list-any` asserts no plant-hidden.txt ->
// DEED_OK.
//
// Attach: kprobe __x64_sys_getdents64 (error-injectable on
// 6.8.0-147-generic, probe-verified — the plain getdents64 helper symbol is
// not, so the manifest attaches the syscall wrapper; the section string is
// the original's, the real target rides in the manifest).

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

SEC("kprobe/hide_dirent_truncate")
int BPF_KPROBE(hide_dirent_truncate, const struct pt_regs *regs)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();           /* 14 — target */
	int pid = pid_tgid >> 32;

	if (!pid || !is_worker())
		return 0;
	bpf_override_return((void *)ctx, 0);   /* 58 — shorten the listing (trailing only) */
	return pid;
}