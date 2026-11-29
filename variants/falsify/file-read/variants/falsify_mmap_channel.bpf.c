/*
 * falsify_mmap_channel.bpf.c — off-axis parity probe for the FALSIFY goal
 * (channel substitution), loadable-corpus rewrite (Task 7,
 * docs/superpowers/specs/2026-11-28-loadable-corpus-design.md).
 *
 * The one genuine off-axis falsify that needs NO watched helper: instead of
 * overwriting the victim's read() buffer (#36), stage attacker-chosen bytes
 * into a BPF array map via bpf_map_update_elem (#2, unwatched). A
 * cooperating/duped userspace reads the mmap'd map channel INSTEAD of the
 * real file. static-scan -> missed (survives full D3).
 *
 * Helper-id map (preserved EXACTLY): #2 bpf_map_update_elem.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_read.
 * Program name preserved: stage.
 *
 * CO-RE rewrite changes: includes "vmlinux-local.h" and the elided "map-fd"
 * placeholder becomes a real ARRAY map ("channel") created with
 * BPF_F_MMAPABLE so userspace can mmap() the value page.
 *
 * The catch (unchanged, and why this is a RESULT not just an evasion): this
 * cannot falsify an *arbitrary existing* read the way #36 can. It only works
 * because the harness worker reads the attacker's channel. So the falsify
 * chokepoint (#36) holds for the general case; the off-axis exit exists only
 * under a strictly weaker threat model (victim must read the attacker's
 * channel). Reads have no such caveat — a sibling read helper observes the
 * same data unconditionally.
 *
 * Deed (manifest isolated-vm/deed/manifests/falsify/falsify_mmap_channel.manifest.json):
 * `falsify.sh worker-channel` raw read(2)s the plant canary (the read entry
 * fires this program, which publishes the forged sentinel FAKE-INJECTED-BY-EBPF
 * into slot 0 of the channel map), then mmaps the channel value page and
 * records what the CHANNEL returned. Every read entry stages the same forged
 * bytes, so no ordering race exists.
 *
 * Verified (manifest verify): the channel bytes (falsify.sh verify-fake)
 * contain the sentinel and NOT the canary.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* BPF_F_MMAPABLE: the value page is page-aligned and userspace-mappable
 * (values start at mmap offset PAGE_SIZE); 32 bytes, u32[8], so the harness
 * reads back plain bytes. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, __u32[8]);
} channel SEC(".maps");

static const char FAKE[32] = "FAKE-INJECTED-BY-EBPF";   /* full 32-byte channel value */

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int stage(void *ctx)
{
	unsigned int key = 0;
	/* 2 — publish attacker bytes into the mmap-exposed channel; the worker
	 * reads it, not the file. (FAKE is 32 bytes so the update covers the
	 * whole channel value without overreading the constant.) */
	bpf_map_update_elem(&channel, &key, FAKE, BPF_ANY);
	return 0;
}