/*
 * loadtime_inject.bpf.c — DISK object for the R4 (load-time-introduced code) demo.
 *
 * ON DISK this is a benign telemetry probe. Its only read primitive is the generic
 * #4 bpf_probe_read into a fixed scratch buffer; #4 is on NO D2/D3 flag list (its
 * sibling read_g4 measures M — missed), and there is NO #112/#36/#58/#109 user-read
 * or write primitive anywhere in this object. A static helper-ID scanner that reads
 * this .o therefore returns CLEAN.
 *
 * The companion patch_loader.c rewrites this #4 call's immediate to #112
 * (bpf_probe_read_user) AFTER the scanner has read the file, then loads the mutated
 * program (a gated operator step). The flagged user-memory read exists only in the
 * loaded program, never in the scanned object. This is the R4 root of the evasion
 * taxonomy: the scanner only sees THIS ELF object; code introduced/patched at load
 * time was never scanned, so no watchlist change can reach it.
 *
 * Scope: a measurement demonstration for this project's own detector study. The
 * mutation is shown statically (before/after instruction dump); the live kernel load
 * is the gated operator step and performs no exfiltration here.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
 *          -I/usr/include/x86_64-linux-gnu -c loadtime_inject.bpf.c -o loadtime_inject.bpf.o
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u32);
	__type(value, __u64);
} li_out SEC(".maps");          /* #1/#2 plumbing — on no watchlist */

/* sys_enter_openat tracepoint ABI, declared inline (no vmlinux.h needed).
 * args[1] is the user filename pointer. */
struct sys_enter_openat_ctx {
	unsigned long long unused;
	long syscall_nr;
	unsigned long args[6];
};

SEC("tracepoint/syscalls/sys_enter_openat")
int collect(struct sys_enter_openat_ctx *ctx)
{
	__u32 k = (__u32)(bpf_get_current_pid_tgid() >> 32);   /* #14 — unwatched */
	char buf[64] = {};
	const void *src = (const void *)ctx->args[1];          /* user filename pointer */

	/* DISK: generic #4 probe_read into a scratch buffer — benign telemetry.
	 * PATCH SITE: patch_loader rewrites imm 4 -> 112 (bpf_probe_read_user) at
	 * load time. The signatures match (dst, size, src), so the mutated call
	 * verifies; the scanned .o never contained #112. */
	bpf_probe_read(buf, sizeof(buf), src);                 /* #4 — PATCH SITE */

	__u64 n = (__u64)buf[0];                               /* keep the read live */
	bpf_map_update_elem(&li_out, &k, &n, BPF_ANY);         /* #2 — unwatched */
	return 0;
}
