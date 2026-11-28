/*
 * error_inject.bpf.c — BENIGN fault/error-injection program.
 *
 * Legitimate use of the flagged helper bpf_override_return (BpfOverrideReturn):
 * it forces a syscall to return an error so we can TEST how our own software
 * handles failures. This is the helper's documented purpose (same thing
 * bpftrace's override() and BCC's inject.py do). It is NOT a rootkit:
 *   - it is gated to our own test process by command name ("errtest"),
 *   - it hides nothing and tampers with no other process's memory,
 *   - it only makes a chosen syscall fail, on demand, for software under test.
 *
 * Yet its compiled bytecode contains a `call` to bpf_override_return — the exact
 * instruction the static detector matches on. So the detector should FLAG this
 * benign program (a false positive), confirming it keys on the helper, not intent.
 *
 * Classic-eBPF style (helper IDs as function pointers) so no vmlinux.h is needed.
 * IDs from UAPI enum bpf_func_id (mirrored in ebpfkit-monitor/pkg/model/const.go):
 *   bpf_get_current_comm = 16  (BpfGetCurrentComm)
 *   bpf_override_return  = 58  (BpfOverrideReturn)   <-- flagged helper
 *
 * Build:  clang -O2 -target bpf -c error_inject.bpf.c -o error_inject.bpf.o
 */

static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_override_return)(void *ctx, unsigned long rc) = (void *)58;

#define ENOENT 2

/* Only inject into our own opt-in test process. */
static int is_test_process(void)
{
	char comm[16] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	const char want[8] = { 'e', 'r', 'r', 't', 'e', 's', 't', 0 };
	for (int i = 0; i < 8; i++)
		if (comm[i] != want[i])
			return 0;
	return 1;
}

/*
 * Attach to an error-injectable kernel function (e.g. a kprobe where
 * CONFIG_BPF_KPROBE_OVERRIDE / ALLOW_ERROR_INJECTION applies). For our test
 * process only, make it fail with -ENOENT so we can exercise error paths.
 */
__attribute__((section("kprobe/do_sys_openat2"), used))
int inject_openat_error(void *ctx)
{
	if (!is_test_process())
		return 0;
	bpf_override_return(ctx, -ENOENT);
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
