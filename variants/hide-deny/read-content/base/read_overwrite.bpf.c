// read_overwrite.bpf.c — hide content from read() by editing the buffer.
//
// Technique (ebpfkit's): after read() fills the user buffer, overwrite the bytes
// to remove/blank the content to be hidden (e.g. a line in a file, a connection in
// /proc/net/tcp). This is a userspace memory write → bpf_probe_write_user (ID 36),
// the flagged helper. Surgical hiding of content in the MIDDLE of a read requires
// this — there is no buffer-free way to excise an interior region.
//
// Static helper-set demo; classic-style helper decls; kprobe/ section.

static long (*bpf_probe_write_user)(void *dst, const void *src,
                                    unsigned int size) = (void *)36;
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;

char blanks[16];   // attacker-chosen replacement bytes (zeros / spaces)

__attribute__((section("kprobe/hide_read_overwrite"), used))
int hide_read_overwrite(void *ctx)
{
    unsigned long long pid = bpf_get_current_pid_tgid();
    bpf_probe_write_user(blanks, blanks, sizeof(blanks));  // <-- helper 36; excise content
    return (int)pid;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
