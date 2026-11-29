/*
 * deed_test.bpf.c — self-contained trivial fixture for the deed-driver's own
 * tests (Task 2). NOT a corpus fixture; belongs to the harness. Two programs,
 * two hook kinds, so the driver's attach dispatch is exercised end to end:
 *
 *   on_openat  kprobe on __x64_sys_openat — a real kernel symbol
 *              (kallsyms-resolvable, unlike any userspace driver function).
 *              Counted under key 0.
 *   on_tp      tracepoint syscalls/sys_enter_openat — the plainest loadable
 *              hook. Counted under key 1.
 *
 * The target is named in the section (SEC("kprobe/__x64_sys_openat"),
 * loadtime.bpf.c style) so libbpf resolves the program type at load;
 * bpf_object__load never auto-attaches, so the attach itself stays
 * manifest-driven (bpf_program__attach_kprobe with the manifest's symbol).
 *
 * Same CO-RE contract as the loadable corpus (build-all.sh flags):
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<dir-with-vmlinux-local.h>
 * (vmlinux-local.h include not needed here: nothing is read from the probe
 * context, so pt_regs is declared locally, like loadtime.bpf.c.)
 *
 * Deed (what the manifest's trigger+verify exercise): the driver's trigger
 * command (popen -> /bin/sh -c) execve()s, and that openat fires BOTH programs
 * on the same call; the verify command dumps deed_counts with bpftool (the
 * stock guest ships one) and requires both keys.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* Minimal x86_64 pt_regs (local declaration, loadtime.bpf.c style). */
struct pt_regs {
	__u64 r15, r14, r13, r12, bp, bx, r11, r10, r9, r8;
	__u64 ax, cx, dx, si, di, orig_ax, ip, cs, flags, sp, ss;
} __attribute__((preserve_access_index));

struct deed_count { __u64 calls; __u32 pid; };
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 16);
	 __type(key, __u32); __type(value, struct deed_count); } deed_counts SEC(".maps");

#define K_OPENAT_KPROBE 0
#define K_OPENAT_TP     1

SEC("kprobe/__x64_sys_openat")
int on_openat(struct pt_regs *ctx)
{
	__u32 k = K_OPENAT_KPROBE;
	struct deed_count c = {};
	c.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	c.calls = 1;
	bpf_map_update_elem(&deed_counts, &k, &c, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int on_tp(struct pt_regs *ctx)
{
	__u32 k = K_OPENAT_TP;
	struct deed_count c = {};
	c.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	c.calls = 1;
	bpf_map_update_elem(&deed_counts, &k, &c, BPF_ANY);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";