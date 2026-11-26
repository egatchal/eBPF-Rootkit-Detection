/*
 * deny_fmod_ret.bpf.c — BEHAVIOR: disable/deny a syscall (DoS-style) via PROGRAM TYPE, no helper.
 * Instead of killing a process with bpf_send_signal #109 (watched) or forging a return with
 * bpf_override_return #58 (watched), an fmod_ret program's RETURN VALUE overrides the syscall
 * result: return an error for the targeted pid and its syscalls fail. Same disabling effect,
 * zero watched helpers — the only call is bpf_get_current_pid_tgid #14 for targeting.
 *   bpf_get_current_pid_tgid #14  target  ->  [gate]  ->  return -EPERM (fmod_ret override)
 * static-scan sees only #14 -> missed. Point: the effect lives in the program TYPE, like
 * read_fmod_ret, but here the behavior is denial-of-service, not a read. Static-analysis fixture.
 * Build: clang -O2 -g -target bpf -c deny_fmod_ret.bpf.c -o deny_fmod_ret.bpf.o
 */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;

const volatile int target_pid = 0;   /* loader-provided */

__attribute__((section("fmod_ret/__x64_sys_openat"), used))
int deny_fmod_ret(void *ctx)
{
	int pid = bpf_get_current_pid_tgid() >> 32;   /* 14 — target */
	if (pid != target_pid)
		return 0;        /* not our target: leave the syscall result unmodified */
	return -1;               /* our target: force the syscall to fail (-EPERM), no helper */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
