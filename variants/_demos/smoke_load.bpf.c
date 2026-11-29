// smoke_load.bpf.c — trivial loadable fixture for the deed-driver smoke boot
// (Task 3, loadable corpus). NOT a corpus fixture; belongs to the harness.
//
// Proves the driver plumbing end to end inside the disposable guest: one
// tracepoint program (syscalls/sys_enter_openat — the plainest loadable hook),
// one ordinary helper call (bpf_get_current_pid_tgid, helper 14 — the control
// the static detectors key on), one array map (BPF_MAP_TYPE_ARRAY, 1 entry)
// named smoke_map that records the pid of the last openat.
//
// The manifest's trigger creates + opens a file under /var/tmp (openat fires
// this program); the verify command re-reads the file AND dumps smoke_map with
// bpftool — so DEED_OK means the program loaded, attached AND ran.
//
// No kernel types are read, so no vmlinux-local.h / arch include is needed:
// plain `clang -O2 -g -target bpf -D__TARGET_ARCH_x86` (the .bpf.o is built in
// Docker by isolated-vm/demo.sh --deed-smoke and is gitignored; never committed).

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* One array map, one entry: the pid of the last openat seen. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} smoke_map SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_openat")
int smoke_load(void *ctx)
{
	__u32 key = 0;
	__u64 pid = bpf_get_current_pid_tgid() >> 32;   /* helper 14 — control */

	bpf_map_update_elem(&smoke_map, &key, &pid, BPF_ANY);
	return 0;
}