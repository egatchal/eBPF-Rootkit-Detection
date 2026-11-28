/*
 * fmodret_selftest.bpf.c — BENIGN fault-injection via the fmod_ret program type.
 *
 * Legitimate use: force a chosen function to return an error so we can TEST how our own
 * software handles that failure path — exactly what BCC/bpftrace fault-injection and the
 * kernel's own BPF error-injection facility do. It is NOT a rootkit:
 *   - gated to our own opt-in test process by command name ("fitest"),
 *   - injects only into a function explicitly marked for error injection,
 *   - tampers with no other process, hides nothing, reads no foreign memory.
 *
 * Why it belongs in the benign suite: it reaches its effect through the *fmod_ret program
 * type* (the return value overrides the call result) with NO helper on any watchlist — the
 * only call is bpf_get_current_comm #16 for the self-gate. So it is the benign MIRROR of the
 * malicious `variants/chain-variety/deny_fmod_ret` and `variants/hide-from-read/read_fmod_ret`.
 *
 * Measurement role: the current detectors (naive, ebpfkit-monitor, static-scan D2) do NOT flag
 * it — correctly, 0 FP. But the proposed Stage-3 **program-type rule** ("flag fmod_ret") WOULD
 * flag it. This fixture is that rule's false-positive probe: it shows the prog-type lever cannot
 * be free, because legitimate fmod_ret fault injection exists.
 *
 * Classic-eBPF style (helper IDs as function pointers); no vmlinux.h.
 * Build: clang -O2 -g -target bpf -c fmodret_selftest.bpf.c -o fmodret_selftest.bpf.o
 */
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;

/* Only inject into our own opt-in test harness. */
static int is_self_test(void)
{
	char comm[16] = {};
	bpf_get_current_comm(comm, sizeof(comm));
	const char want[7] = { 'f', 'i', 't', 'e', 's', 't', 0 };
	for (int i = 0; i < 7; i++)
		if (comm[i] != want[i])
			return 0;
	return 1;
}

__attribute__((section("fmod_ret/bpf_fentry_test1"), used))
int fmodret_selftest(void *ctx)
{
	if (!is_self_test())
		return 0;        /* not our harness: leave the result untouched */
	return -12;              /* our harness: inject -ENOMEM to exercise its error path */
}
char _license[] __attribute__((section("license"), used)) = "GPL";
