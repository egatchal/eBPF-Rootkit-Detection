/*
 * deny_signal.bpf.c — cross-goal parity probe: reach DENY via the KILL chokepoint.
 *
 * Instead of forging the syscall return (#58), deny an execve by killing the caller with
 * bpf_send_signal (#109, WATCHED) on syscall entry. The process never completes the exec.
 *
 * Result it records: deny is reachable by *borrowing* the kill primitive — but that primitive
 * is itself on the watchlist, so the route is CAUGHT (#109). Escaping one chokepoint by using
 * another does not evade; it just moves to a second watched helper. Reinforces that the forge/
 * kill side of the surface is helper-chokepointed, unlike the sibling-rich read side.
 *
 * Classic-eBPF style; id from UAPI enum bpf_func_id. Offsets elided.
 * Build: clang -O2 -g -target bpf -c deny_signal.bpf.c -o deny_signal.bpf.o
 */

static long (*bpf_send_signal)(unsigned int sig) = (void *)109;

__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int deny(void *ctx)
{
	bpf_send_signal(9);  /* 109 — SIGKILL the caller so the exec is denied */
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
