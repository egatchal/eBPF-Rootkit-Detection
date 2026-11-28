// read_fmod_ret.bpf.c — hide trailing content from read() with NO flagged helper.
//
// Same end-goal as read_truncate.bpf.c (shorten what read() returns so the caller
// sees fewer bytes), but reached through the fmod_ret PROGRAM TYPE instead of the
// bpf_override_return helper:
//
//   read_overwrite.bpf.c   -> bpf_probe_write_user (ID 36)   [FLAGGED]  interior edit
//   read_truncate.bpf.c    -> bpf_override_return  (ID 58)   [FLAGGED]  trailing hide
//   read_fmod_ret.bpf.c    -> fmod_ret return value, NO call [MISSED]   trailing hide
//
// An fmod_ret/fexit program's RETURN VALUE overrides the syscall result, so returning
// a shortened count truncates the bytes the caller sees — the same effect as
// override_return, but with zero helpers on the watched list. The only helper here is
// bpf_get_current_pid_tgid (ID 14, not watched), used solely to target a PID. This is
// why a helper-set detector is structurally blind to it: the effect lives in the
// program TYPE, not in a helper call.
//
// Static helper-set demo. Loading it live (does the kernel honor the override on this
// syscall?) is the gated operator step in the isolated VM — not performed here.

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14; // ID 14, NOT watched

const volatile int target_pid = 0;

// fmod_ret over read(): program return value becomes the modified syscall return.
__attribute__((section("fmod_ret/__x64_sys_read"), used))
int hide_read_fmod_ret(void *ctx)
{
    int pid = bpf_get_current_pid_tgid() >> 32;
    if (pid != target_pid)
        return 0;        // not our target: leave the result unmodified

    // Our target: report 0 bytes read, hiding the (trailing) content. No buffer is
    // written and no watched helper is called.
    return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
