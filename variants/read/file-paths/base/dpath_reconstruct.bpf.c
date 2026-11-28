/*
 * dpath_reconstruct.bpf.c — EVASION (different mechanism entirely): recover the opened
 * pathname with bpf_d_path (#147), which rebuilds a path by walking the kernel dentry
 * chain. No user read, no manual struct-offset walk — and #147 is not in static-scan's
 * watched set ("36 58 109 112"), so it scans MISSED.
 *
 * Shows the read behavior isn't even tied to a "read" primitive: on an fexit/LSM hook you
 * hold the struct file*, and d_path hands back the full pathname directly.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Build:
 *   clang -O2 -g -target bpf -c dpath_reconstruct.bpf.c -o dpath_reconstruct.bpf.o
 */

static long (*bpf_d_path)(void *path, char *buf, unsigned int sz) = (void *)147;

char path[256];

__attribute__((section("fexit/security_file_open"), used))
int recover_path(void *ctx)
{
	/* ctx carries the struct file*; d_path reconstructs the name from its dentry */
	bpf_d_path((void *)ctx, path, sizeof(path));  /* 147 — unwatched */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
