/*
 * self_write_test.bpf.c — BENIGN use of bpf_probe_write_user.
 *
 * Legitimate test harness: on an opt-in basis (our own "wtest" process only), it
 * writes a known fault sentinel into *its own* read() buffer so we can exercise
 * the program's error/parse-handling paths — a userspace fault-injection trick.
 * It writes only into the calling process's own memory, hides nothing, and
 * tampers with no other process. (A debugger or hot-patch tool uses the same
 * primitive on a process it owns.)
 *
 * Yet its bytecode contains a `call` to bpf_probe_write_user — the headline
 * flagged helper. So a helper-based detector should FLAG it (a false positive),
 * identically to how it flags ebpfkit's buffer-falsification probes.
 *
 * Classic-eBPF style (helper IDs as function pointers); no vmlinux.h needed.
 * IDs from UAPI enum bpf_func_id (mirrored in ebpfkit-monitor/pkg/model/const.go):
 *   bpf_get_current_comm = 16  (BpfGetCurrentComm)
 *   bpf_probe_write_user = 36  (BpfProbeWriteUser)   <-- headline flagged helper
 *
 * Build:  clang -O2 -target bpf -c self_write_test.bpf.c -o self_write_test.bpf.o
 */

static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static long (*bpf_probe_write_user)(void *dst, const void *src,
                                    unsigned int size) = (void *)36;

/* Only inject into our own opt-in test process. */
static int is_test_process(void)
{
	char comm[16] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	const char want[6] = { 'w', 't', 'e', 's', 't', 0 };
	for (int i = 0; i < 6; i++)
		if (comm[i] != want[i])
			return 0;
	return 1;
}

char sentinel[8] = { 'F', 'A', 'U', 'L', 'T', '!', 0, 0 };

/*
 * Attach at read() return; for our test process, overwrite the start of its own
 * just-filled buffer with the fault sentinel so the caller can test how it
 * handles corrupted input. ctx layout is not dereferenced here (static-analysis
 * fixture); a real loader passes the buffer pointer in.
 */
__attribute__((section("kretprobe/__x64_sys_read"), used))
int self_write_fault(void *ctx)
{
	if (!is_test_process())
		return 0;
	/* dst would be the caller's own buffer pointer, supplied by the loader. */
	bpf_probe_write_user((void *)0, sentinel, sizeof(sentinel));
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
