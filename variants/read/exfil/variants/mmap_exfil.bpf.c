/*
 * mmap_exfil.bpf.c — coverage fixture (Pattern 1: exfil without an exfil helper).
 * Stages data into a BPF_MAP_TYPE_ARRAY (map_update_elem #2) that userspace mmaps, so no
 * ringbuf/perf_event_output appears. static-scan sees only #14/#2 -> missed. Point: an
 * exfil-helper detector has nothing to match; the channel is a shared map.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — wrappers in bpf/bpf_helpers.h emit
 * the same call immediates; pre-rewrite row: D2=missed D3=missed):
 *   bpf_get_current_pid_tgid #14  source: the trigger process's own identity
 *   bpf_map_update_elem        #2  publish the datum into the shared map
 *   — same two calls, same order; no kfuncs.
 * Section preserved EXACTLY: kprobe/do_sys_openat2. Program name preserved: stage.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>; the classic `unsigned long shared[64]` stand-in ("stands in for
 * the mmap'd array map value") becomes the real thing: a BPF_MAP_TYPE_ARRAY named shared
 * with BPF_F_MMAPABLE (64 entries x __u64 — the classic 64-slot shape — value page
 * userspace mmaps from offset 0, like the falsify family's channel map). Key change
 * (array maps are indexed, not hashed): the index is slot 0 and the value carries the
 * datum — the classic used pid_tgid as both pseudo-key and value; the datum IS the
 * pid_tgid, now in slot 0 where the mmap reader expects it.
 *
 * Attach point note: kprobe/do_sys_openat2 — do_sys_openat2 is a real static kernel symbol
 * (fs/open.c, in kallsyms; NOT in the types-only vmlinux-local.h snapshot, which never
 * carries FUNC entries) — bpf_program__attach_kprobe resolves it by name at attach time;
 * kprobe attach needs no BTF. Verified in-guest by the deed run (openat -> this probe).
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/mmap_exfil.manifest.json triggers
 * /root/deed/triggers/read-exfil.sh deed-mmap-exfil, which records its own pid_tgid
 * (python3 getpid; single-threaded -> pid == tgid) and opens the harness plant file
 * /var/tmp/plant.txt — an openat(2), which lands in do_sys_openat2 and fires this program.
 * Expected in-guest effect: shared[0] == the trigger's pid_tgid, readable through the
 * mmap'd value page (NOT through an exfil helper — the whole point of the channel).
 * Verified (read-exfil.sh verify-mmap-exfil): the harness mmaps the pinned shared map's
 * value area (page from offset 0) and requires the u64 at slot 0 == the recorded
 * pid_tgid => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   mmap_exfil.bpf.c -o mmap_exfil.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* BPF_F_MMAPABLE: the value area is page-aligned and userspace-mappable from offset 0;
 * 64 slots x __u64 (the classic `shared[64]` shape). */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 64);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);   /* slot index */
	__type(value, __u64);
} shared SEC(".maps");

__attribute__((section("kprobe/do_sys_openat2"), used))
int stage(struct pt_regs *ctx)
{
	__u32 idx = 0;
	__u64 k = bpf_get_current_pid_tgid();          /* 14 — the datum */
	bpf_map_update_elem(&shared, &idx, &k, 0);     /* 2 — publish into the shared map */
	return 0;
}