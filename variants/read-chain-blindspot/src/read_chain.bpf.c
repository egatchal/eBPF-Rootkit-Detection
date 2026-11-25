/*
 * read_chain.bpf.c — EVASION variant: recover a syscall's user string WITHOUT any
 * user-read helper, by reading the kernel-side copy ("let the kernel copy_from_user
 * for you, then read the kernel copy").
 *
 * Same observable result as benign/read-user-trace — recover the openat() pathname —
 * but that fixture uses bpf_probe_read_user (#112, FLAGGED) and static-scan reports it
 * CAUGHT. This one reaches the same bytes through a chain of UNWATCHED helpers, so the
 * helper-set scanner finds no flagged id and returns MISSED. Proves #112 is a soft
 * tripwire: hook one frame later (kretprobe, after the kernel's own copy_from_user) and
 * read the kernel-side buffer instead of the user pointer.
 *
 * Chain (every id is UNWATCHED by static-scan's "36 58 109 112" set):
 *   bpf_get_current_pid_tgid  = 14   target selection (whose syscall)
 *   bpf_get_current_task      = 35   reach the task_struct
 *   bpf_probe_read_kernel     = 113  follow a kernel pointer field
 *   bpf_probe_read_kernel_str = 115  pull the already-copied-in kernel string
 * Deliberately NOT used: 112/114 (user reads), 36 (write_user), 58 (override), 109 (signal).
 *
 * Classic-eBPF style, no vmlinux.h; IDs from UAPI enum bpf_func_id. As in
 * benign/read-user-trace, this is a static-analysis fixture — the kernel struct offset
 * is elided; the call SEQUENCE is what the scanner parses.
 *
 * Build: clang -O2 -g -target bpf -c read_chain.bpf.c -o read_chain.bpf.o
 */

static long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, unsigned int size,
                                         const void *unsafe_ptr) = (void *)115;

char path[256];
void *kptr;

/*
 * At openat() RETURN, the kernel has already copied the user pathname into its own
 * structures. Recover it from the kernel side — no user-memory read needed.
 */
__attribute__((section("kretprobe/do_sys_openat2"), used))
int recover_openat(void *ctx)
{
	long id = bpf_get_current_pid_tgid();        /* 14  — target selection */
	void *task = (void *)bpf_get_current_task(); /* 35  — reach task_struct */
	bpf_probe_read_kernel(&kptr, sizeof(kptr), task);      /* 113 — walk kernel ptr */
	bpf_probe_read_kernel_str(path, sizeof(path), kptr);   /* 115 — kernel-side string */
	return (int)id;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
