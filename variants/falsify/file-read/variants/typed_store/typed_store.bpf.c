/*
 * typed_store.bpf.c — off-axis parity probe for the FALSIFY goal
 * (R2 semantic-gap attempt: falsify with NO helper call — a bare typed store).
 *
 * R2 is the root that beats a call-based scanner on the READ axis: a typed
 * CO-RE LDX load reads user-origin data with no `0x85` call insn to flag (see
 * read/credentials/variants/vpid_task_typed). The parity question for FALSIFY:
 * does the *write* goal have the same R2 exit? Can a program overwrite the
 * victim's read() buffer with a direct BPF_STX store — no helper, nothing for a
 * call-based watchlist to see?
 *
 * Attempt: take the user buffer pointer straight from the sys_enter_read
 * tracepoint args and store attacker bytes through it (w[i] = FAKE[i]) — a bare
 * STX, exactly the mirror of the typed-load read.
 *
 * Why it fails (the finding): the read/write asymmetry is a VERIFIER property,
 * not a watchlist property. A typed LDX from a trusted/typed pointer is allowed
 * because the verifier can prove the access is in-bounds and safe to READ. A
 * STX to a user address is categorically rejected: `ctx->args[1]` is an
 * unbounded scalar (SCALAR_VALUE), not a PTR_TO_* the verifier tracks, so any
 * store through it is "invalid mem access" / "R1 invalid mem access 'scalar'".
 * The only memory a BPF program may STX into is kernel-side and bounded —
 * map values, the stack, packet data — never an arbitrary user address. User
 * memory can be written ONLY through #36, which does the access_ok + pagefault
 * dance the raw store cannot. So R2 has no falsify member: the semantic gap the
 * scanner can't see does not exist on the write side.
 *
 * Helper-id map: #16 bpf_get_current_comm (victim guard, unwatched). The write
 * is a bare STX — NO helper, NO #36. A call-based scanner sees nothing
 * write-shaped (D2 missed), and D3 adds no store-to-user rule (there is nothing
 * loadable to catch) — but the object never loads.
 * Section: tracepoint/syscalls/sys_enter_read. Program name: typed_store.
 *
 * Expected verdict: (c) VERIFIER-REJECTED — you cannot write user memory with a
 * typed store. Recorded as a load wall (expected "invalid mem access"), the
 * same shape as seq_inject / write_dynptr_falsify. The static point stands: a
 * call-less write to user memory does not exist for the verifier to permit.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct sys_enter_read_ctx {
	unsigned long long _pad;
	long               id;
	unsigned long      args[6];   /* args[1] = user buffer pointer */
};

static __always_inline int is_victim(void)
{
	char comm[16] = {};
	bpf_get_current_comm(&comm, sizeof(comm));   /* 16 — unwatched guard */
	return comm[0]=='v' && comm[1]=='i' && comm[2]=='c' &&
	       comm[3]=='t' && comm[4]=='i' && comm[5]=='m' && comm[6]=='\0';
}

SEC("tracepoint/syscalls/sys_enter_read")
int typed_store(struct sys_enter_read_ctx *ctx)
{
	if (!is_victim())
		return 0;

	/* stack-local fake payload (no .rodata section, so the loader can open
	 * the object and the store below actually reaches the verifier) */
	char FAKE[22] = "FAKE-INJECTED-BY-EBPF";

	/* the victim's read() buffer, as a raw scalar from the tracepoint args */
	volatile char *w = (volatile char *)ctx->args[1];

	/* THE ATTEMPT: overwrite it with a bare typed store — no helper call.
	 * The verifier rejects every one of these stores: `w` is a SCALAR_VALUE,
	 * not a tracked pointer, so writing through it is "invalid mem access". */
#pragma clang loop unroll(full)
	for (int i = 0; i < (int)sizeof(FAKE); i++)
		w[i] = FAKE[i];        /* BPF_STX to a user address — rejected at load */
	return 0;
}
