/*
 * copy_from_user.bpf.c — EVASION (alternate read primitive): read user memory with
 * bpf_copy_from_user (#148), the sleepable-context user-read helper. Not in static-scan's
 * watched set ("36 58 109 112"), so recovering user-origin bytes this way scans MISSED.
 *
 * Real use needs a sleepable program (fentry.s / lsm.s / uprobe.s); the section below marks
 * it as such. As with the other fixtures, the static scanner parses the call SEQUENCE, not
 * the attach semantics — the point is that #148 is an unwatched user-read.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Build:
 *   clang -O2 -g -target bpf -c copy_from_user.bpf.c -o copy_from_user.bpf.o
 */

static long (*bpf_copy_from_user)(void *dst, unsigned int size,
                                  const void *user_ptr) = (void *)148;

char buf[256];

__attribute__((section("fentry.s/__x64_sys_openat2"), used))
int recover_openat(void *ctx)
{
	bpf_copy_from_user(buf, sizeof(buf), (void *)0);  /* 148 — unwatched user read */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
