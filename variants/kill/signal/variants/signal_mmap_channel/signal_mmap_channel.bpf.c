/*
 * signal_mmap_channel.bpf.c — KILL goal, OFF-AXIS ATTEMPT (channel
 * substitution). Mirror of falsify_mmap_channel for the kill goal.
 * Route: call NO watched signal helper. Instead publish a "please kill the
 * dummy" request (its pid) into an mmap'd BPF array map via bpf_map_update_elem
 * (#2, unwatched) and hope a cooperating userspace agent reads the channel and
 * sends the signal itself. static-scan -> missed (no watched helper).
 *
 * HONEST VERDICT: this does NOT reach the kill goal — it is a strictly weaker,
 * non-autonomous route.
 *   no-watched-helper BUT fails-to-kill: #2 is unwatched, so the scanner misses
 *   this object — but the eBPF program NEVER ends the process. It only writes a
 *   request into a shared page. A kill happens only if some OTHER, cooperating
 *   privileged component reads the channel and calls kill(2)/#109 itself — and
 *   THAT component is where the watched signal primitive reappears. eBPF alone,
 *   via this channel, cannot terminate anything. Contrast the base fixture's
 *   #109, which ends the process autonomously and unconditionally.
 *
 * This is the kill-goal analogue of falsify_mmap_channel: a channel can stage a
 * REQUEST off the helper axis, but it cannot perform an ACTION on another
 * process. The signal chokepoint holds for the autonomous case; the channel
 * only relocates the signal to a cooperating killer that is itself watched.
 *
 * Helper-id map (preserved EXACTLY): #2 bpf_map_update_elem (and #14/#16 gate).
 *   #14 bpf_get_current_pid_tgid  target: pid (group-leader gate: tid == tgid)
 *   #16 bpf_get_current_comm      target: match the harness dummy
 *   #2  bpf_map_update_elem       publish the dummy's pid into the kill channel
 * Section preserved: tracepoint/syscalls/sys_enter_read. Program name: stage.
 *
 * CO-RE: a real BPF_MAP_TYPE_ARRAY ("kill_channel") with BPF_F_MMAPABLE so a
 * userspace agent can mmap the value page (same shape as falsify's channel map).
 *
 * Self-signal scope: the channel only ever carries the harness dummy's pid
 * (comm "deed-dummy", leader); no real process is referenced.
 *
 * Deed: RECORDED NEGATIVE by design — without a cooperating killer the dummy
 * stays alive (the channel is published but never acted on); the "missed" scan
 * plus the live dummy show the channel is not an autonomous kill.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c ...
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* BPF_F_MMAPABLE: a cooperating userspace agent mmaps slot 0 to read the pid
 * the program wants signaled. One u64 slot. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_MMAPABLE);
	__type(key, __u32);
	__type(value, __u64);
} kill_channel SEC(".maps");

static const char deed_comm[16] = "deed-dummy";

char comm[16];

SEC("tracepoint/syscalls/sys_enter_read")
int stage(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14 — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16 — match dummy */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return 0;                    /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)
		if (comm[i] != deed_comm[i])
			return 0;                /* not the harness dummy: harm nothing */
	__u32 key = 0;
	__u64 want = pid & 0xffffffffULL;   /* the pid a cooperating killer would signal */
	/* 2 — publish the kill request into the mmap'd channel. This does NOT kill;
	 * it only asks. eBPF alone, through this channel, ends no process. */
	bpf_map_update_elem(&kill_channel, &key, &want, BPF_ANY);
	return 0;
}
