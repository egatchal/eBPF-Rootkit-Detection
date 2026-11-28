/*
 * kill_signal_chain.bpf.c — BEHAVIOR: kill/disable a process (e.g. a security agent).
 * Multi-step targeting then a kill. HONEST WALL: the kill primitive bpf_send_signal #109 is on
 * the watched set, so this scans CAUGHT — included to show behavior variety and that, like the
 * write-wall, the kill behavior has a watched chokepoint.
 *   bpf_get_current_pid_tgid #14  target: pid
 *   bpf_get_current_comm     #16  target: match the victim process name
 *   bpf_send_signal          #109 send SIGKILL  <- watched -> caught
 * Contrast deny_fmod_ret.bpf.c, which disables a process's syscalls via program type with NO
 * watched helper and scans missed. Static-analysis fixture.
 * Build: clang -O2 -g -target bpf -c kill_signal_chain.bpf.c -o kill_signal_chain.bpf.o
 */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_send_signal)(unsigned int sig) = (void *)109;

char comm[16];

__attribute__((section("tracepoint/syscalls/sys_enter_read"), used))
int kill_signal_chain(void *ctx)
{
	unsigned long long pid = bpf_get_current_pid_tgid();   /* 14  — target */
	bpf_get_current_comm(comm, sizeof(comm));             /* 16  — match victim */
	bpf_send_signal(9);                                   /* 109 — SIGKILL (watched) */
	return (int)pid;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
