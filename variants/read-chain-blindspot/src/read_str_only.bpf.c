/*
 * read_str_only.bpf.c — EVASION (sibling-id swap): recover the openat() pathname with
 * ONLY bpf_probe_read_user_str (#114). static-scan's watched set is "36 58 109 112", so
 * #114 — the literal string-reading sibling of the flagged #112 — is not in it.
 *
 * benign/read-user-trace calls BOTH #114 and #112 and is CAUGHT (on #112). Drop the #112
 * call and the identical capability (read the user pathname) scans MISSED. Cheapest
 * possible evasion: one helper swap, no chain.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Build:
 *   clang -O2 -g -target bpf -c read_str_only.bpf.c -o read_str_only.bpf.o
 */

static long (*bpf_probe_read_user_str)(void *dst, unsigned int size,
                                       const void *unsafe_ptr) = (void *)114;

char path[256];

__attribute__((section("kprobe/do_sys_openat2"), used))
int trace_openat(void *ctx)
{
	bpf_probe_read_user_str(path, sizeof(path), (void *)0);  /* 114 — unwatched */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
