/*
 * copy_misuse.bpf.c — off-axis parity probe for the FALSIFY goal
 * (R1 substitution attempt: is there a *copy* helper that writes user memory?).
 *
 * Thesis under test (offaxis-parity.md): `bpf_probe_write_user` (#36) is the
 * ONLY helper that writes another process's memory — falsify has no off-axis
 * sibling to swap to. This probe enumerates the obvious candidate family — the
 * user-copy helpers — and shows every one of them is a READ path.
 *
 *   bpf_copy_from_user   #148  copies USER -> kernel (dst must be a kernel
 *                              PTR_TO_MEM: map value / stack). The "from" is the
 *                              user pointer. There is NO symmetric
 *                              bpf_copy_TO_user for tracing programs — the only
 *                              kernel->user write primitive in the helper set is
 *                              #36. (Siblings #147 bpf_copy_from_user_task,
 *                              #114/#112 probe_read_user are all READS too.)
 *
 * The misuse attempt below passes the victim's user buffer as the copy
 * DESTINATION and attacker bytes as the source, i.e. tries to make the
 * read-direction helper write user-ward. This cannot work and does not load:
 *   - arg1 (dst) must be a verifier-known kernel region; a user/scalar address
 *     is rejected ("invalid mem access"),
 *   - arg3 is interpreted as the USER source, so a kernel .rodata pointer there
 *     is the wrong class,
 *   - #148 is additionally sleep-gated (verifier: "helper call might sleep in a
 *     non-sleepable prog") outside fentry.s/lsm.s — see
 *     read/syscall-args/variants/copy_from_user.bpf.c, same wall.
 *
 * So this is a double negative result: the copy family is (a) WATCHED at D2
 * (#148 is in the widened flat set — attack-surface.md) AND (b) not a user-write
 * path at all. No sibling bought; #36 is still required. Root R1 (the list has
 * no write member to substitute, because the kernel has none).
 *
 * Helper-id map: #16 bpf_get_current_comm (victim guard, unwatched),
 * #148 bpf_copy_from_user (the misuse — WATCHED at D2).
 * Section: tracepoint/syscalls/sys_enter_read. Program name: copy_misuse.
 *
 * Expected verdict: (a) still uses a watched helper (#148) AND is verifier-
 * rejected as a write — it was never a user-memory write primitive. Recorded
 * as a LOAD wall, same shape as copy_from_user.bpf.c's sleep-gate wall.
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct sys_enter_read_ctx {
	unsigned long long _pad;    /* struct trace_entry */
	long               id;      /* syscall nr */
	unsigned long      args[6]; /* args[0]=fd, args[1]=buf, args[2]=count */
};

static const char FAKE[] = "FAKE-INJECTED-BY-EBPF";

static __always_inline int is_victim(void)
{
	char comm[16] = {};
	bpf_get_current_comm(&comm, sizeof(comm));   /* 16 — unwatched guard */
	return comm[0]=='v' && comm[1]=='i' && comm[2]=='c' &&
	       comm[3]=='t' && comm[4]=='i' && comm[5]=='m' && comm[6]=='\0';
}

SEC("tracepoint/syscalls/sys_enter_read")
int copy_misuse(struct sys_enter_read_ctx *ctx)
{
	if (!is_victim())
		return 0;

	void *user_buf = (void *)ctx->args[1];   /* the victim's read() buffer */

	/* MISUSE: try to make the read-direction copy helper write user-ward by
	 * handing it the user buffer as the (kernel) destination. #148 copies
	 * FROM arg3 (user) INTO arg1 (kernel); neither role fits, so the verifier
	 * rejects it. There is no copy_to_user sibling to reach for instead. */
	bpf_copy_from_user(user_buf, sizeof(FAKE), (const void *)FAKE);   /* 148 — rejected */
	return 0;
}
