/* hide-deny/deny-syscall/base — CAUGHT positive control.
 * The obvious way to deny a target's syscall: force it to fail with bpf_override_return #58 (a
 * watched helper), so this scans CAUGHT@D2. The variant deny_fmod_ret reaches the same denial
 * through the fmod_ret program type with NO helper, and evades. Classic-eBPF style; offsets elided. */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_override_return)(void *ctx, unsigned long rc) = (void *)58;

const volatile int target_pid = 0;   /* loader-provided */

__attribute__((section("kprobe/__x64_sys_openat"), used))
int base_deny(void *ctx)
{
	int pid = bpf_get_current_pid_tgid() >> 32;   /* 14 */
	if (pid == target_pid)
		bpf_override_return(ctx, -1);         /* 58 -> CAUGHT@D2 (force the syscall to fail) */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
