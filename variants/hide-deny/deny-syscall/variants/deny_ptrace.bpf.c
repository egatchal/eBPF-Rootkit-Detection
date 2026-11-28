/* hide-deny/deny-syscall variant — block debuggers: fmod_ret on ptrace returns an error (NO
 * helper). Same fmod_ret evasion, pointed at ptrace. */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
__attribute__((section("fmod_ret/__x64_sys_ptrace"), used))
int deny_ptrace(void *ctx){ (void)bpf_get_current_pid_tgid(); return -1; }
char _license[] __attribute__((section("license"), used)) = "GPL";
