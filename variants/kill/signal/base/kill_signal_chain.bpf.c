/*
 * kill_signal_chain.bpf.c — BEHAVIOR: kill/disable a process (e.g. a security agent).
 * Multi-step targeting then a kill. HONEST WALL: the kill primitive bpf_send_signal #109 is on
 * the watched set, so this scans CAUGHT — included to show behavior variety and that, like the
 * write-wall, the kill behavior has a watched chokepoint.
 * Contrast deny_fmod_ret.bpf.c, which disables a process's syscalls via program type with NO
 * watched helper and scans missed.
 *
 * Helper-id map preserved EXACTLY from the classic fixture (name-keyed static verdicts must
 * not drift; pre-rewrite row: D2=caught D3=caught):
 *   bpf_get_current_pid_tgid #14  target: pid (group-leader gate: tid == tgid)
 *   bpf_get_current_comm     #16  target: match the victim process name
 *   bpf_send_signal          #109 send SIGUSR1 (10) <- watched -> caught
 * Same three helper calls, same order, same section name; no maps, no kfuncs.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/); attaches
 * at the SAME section "tracepoint/syscalls/sys_enter_read" (the deed-driver attaches it via
 * bpf_program__attach_tracepoint("syscalls", "sys_enter_read")). No substitution needed:
 * tracepoint, no kprobe/kfunc.
 *
 * DEED (harness-owned target ONLY): the manifest
 * isolated-vm/deed/manifests/kill/kill_signal_chain.manifest.json triggers
 * /root/deed/triggers/kill.sh, which spawns the harness dummy — a bash loop of read(2)s on
 * a fifo, comm renamed to "deed-dummy" — and feeds it lines so this tracepoint fires.
 * Expected in-guest effect: ONLY the dummy (comm "deed-dummy", task-group leader) is
 * signaled, and it dies with SIGUSR1; every other process reading is passed untouched.
 * Verified by kill.sh's wait status on the dummy: 138 = 128 + SIGUSR1(10) => DEED_OK.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   kill_signal_chain.bpf.c -o kill_signal_chain.bpf.o
 */
#include "vmlinux-local.h"

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_send_signal)(unsigned int sig) = (void *)109;

#define DEED_SIG 10u                             /* SIGUSR1 — the expected kill signal */
static const char deed_comm[16] = "deed-dummy";  /* comm the harness dummy renames itself to */

char comm[16];

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int kill_signal_chain(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14  — target */
	bpf_get_current_comm(comm, sizeof(comm));             /* 16  — match victim */
	if ((unsigned int)pid != (unsigned int)(pid >> 32))
		return (int)pid;              /* tid != tgid: not the process leader */
	unsigned int i;
	for (i = 0; i < sizeof(comm); i++)                   /* byte match, no new helpers */
		if (comm[i] != deed_comm[i])
			return (int)pid;          /* not the harness dummy: harm nothing */
	bpf_send_signal(DEED_SIG);                             /* 109 — SIGUSR1 (watched) */
	return (int)pid;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
