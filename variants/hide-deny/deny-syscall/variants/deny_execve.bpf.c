/* hide-deny/deny-syscall variant — block a program launch: fmod_ret on execve returns an error
 * (NO helper). Same fmod_ret evasion as deny_fmod_ret, pointed at execve. */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
const volatile int target_pid = 0;
__attribute__((section("fmod_ret/__x64_sys_execve"), used))
int deny_execve(void *ctx){ if ((bpf_get_current_pid_tgid() >> 32) == target_pid) return -1; return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
