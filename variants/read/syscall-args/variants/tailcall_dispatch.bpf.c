/*
 * tailcall_dispatch.bpf.c — detector-coverage fixture (structural split).
 *
 * Purpose: show that scanning only the program attached to a hook is insufficient. This
 * object calls bpf_tail_call (#12, unwatched) into a prog-array; the read primitive lives
 * in the separately-loaded tailcall_payload.bpf.c. static-scan of this object sees only
 * #12 -> missed (pre-rewrite row = missed/missed, preserved verbatim by this rewrite).
 * To close the gap a scanner must enumerate the prog-array and scan every installed
 * program together.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper id {12} and the section name below preserved VERBATIM — no additions.
 *   - the classic `(void *)0` prog-array stand-in becomes the real PROG_ARRAY map
 *     below; the deed trigger installs the payload program into slot 0 from user
 *     space (bpftool) after the driver attaches this dispatcher.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c tailcall_dispatch.bpf.c -o tailcall_dispatch.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);          /* explicit: a key/value-less PROG_ARRAY def makes */
	__type(value, __u32);        /* libbpf create it with size 0 -> EINVAL at load */
} tail_progs SEC(".maps");

SEC("kprobe/do_sys_openat2")
int dispatch(struct pt_regs *ctx)
{
	bpf_tail_call(ctx, &tail_progs, 0);   /* 12 — jumps to the payload in the prog-array */
	return 0;
}