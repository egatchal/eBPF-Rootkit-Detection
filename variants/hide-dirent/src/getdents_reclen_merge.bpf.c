// getdents_reclen_merge.bpf.c — LinkPro-style directory-entry hiding.
//
// Technique: instead of overwriting the hidden entry's bytes (ebpfkit's approach),
// add the hidden entry's d_reclen to the PRECEDING record's d_reclen, so the
// kernel's dirent walker steps over the hidden entry. This is the method the
// Synacktiv LinkPro write-up describes (see ../../../docs/linkpro.md).
//
// The point for us: writing the modified d_reclen back into the caller's buffer is
// STILL a userspace memory write, and eBPF has exactly one primitive for that —
// bpf_probe_write_user (ID 36), the flagged helper. So the clever trick does NOT
// avoid the watched helper; it only writes *less*. Static helper-set demo (need
// not load); classic-style helper decls so no vmlinux.h. Section is kprobe/ only
// so the detector's 2021-era ELF loader classifies the program (see seq_inject).

static long (*bpf_probe_read_user)(void *dst, unsigned int size,
                                   const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_write_user)(void *dst, const void *src,
                                    unsigned int size) = (void *)36;
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;

char buf_ptr[8];   // stands in for the user dirent buffer address

__attribute__((section("kprobe/hide_dirent_reclen"), used))
int hide_dirent_reclen(void *ctx)
{
    unsigned long long pid = bpf_get_current_pid_tgid();

    // read the preceding record's d_reclen, absorb the hidden entry, write it back
    unsigned short reclen = 0;
    bpf_probe_read_user(&reclen, sizeof(reclen), buf_ptr);
    reclen += 32;                                    // absorb hidden entry's reclen
    bpf_probe_write_user(buf_ptr, &reclen, sizeof(reclen));  // <-- helper 36, still required

    return (int)pid;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
