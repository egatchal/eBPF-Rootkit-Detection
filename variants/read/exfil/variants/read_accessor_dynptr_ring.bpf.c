/*
 * read_accessor_dynptr_ring.bpf.c — BEHAVIOR: observe (read + exfil). Multi-step, no #113.
 *   bpf_get_current_pid_tgid #14   target: pid
 *   bpf_get_current_uid_gid  #15   target: creds
 *   bpf_get_current_comm     #16   target: process name
 *   bpf_dynptr_from_mem [kfunc]    wrap a region in a dynptr (no helper id)
 *   bpf_dynptr_read     [kfunc]    copy bytes out of it (no helper id)
 *   bpf_ringbuf_reserve #131       reserve an output record
 *   bpf_ringbuf_submit  #132       publish it to userspace
 * Identity via accessors, read via dynptr kfuncs, exfil via ringbuf — seven hops, no #113,
 * and nothing on the watched set (static-scan models no exfil helpers... except the D3
 * KFUNC rule: the name bpf_dynptr_from_mem IS on its dangerous-kfunc list — hence this
 * fixture's D3=caught row). No #113 anywhere: the read leg is a dynptr, not a probe.
 *
 * Helper-id map (preserved EXACTLY — raw function-pointer declarations, the classic form;
 * wrappers in bpf/bpf_helpers.h emit the same immediates but are NOT usable here, see the
 * kfunc note below; pre-rewrite row: D2=missed D3=caught):
 *   bpf_get_current_pid_tgid #14, bpf_get_current_uid_gid #15, bpf_get_current_comm #16,
 *   bpf_ringbuf_reserve #131, bpf_ringbuf_submit #132 — same five calls, same order.
 * KFUNC names preserved EXACTLY (the D3 KFUNC rule matches names, not protos). The
 * .ksyms externs are a RECORDED WALL on the guest kernel — probe-verified in-guest
 * (read-exfil.sh probe-kernel, RAW BTF dump of /sys/kernel/btf/vmlinux): 6.8.0-147-generic
 * carries bpf_dynptr_from_mem/bpf_dynptr_read as HELPERS (#197/#201), and their BTF FUNC
 * entries hold nameless ALL-SCALAR protos (vlen=5, every param a u64 typedef, from_mem
 * with a trailing __ur_1) —
 *   [119000] FUNC 'bpf_dynptr_from_mem' -> [118999] FUNC_PROTO ret u64 vlen=5 (5 x u64)
 *   [119012] FUNC 'bpf_dynptr_read'     -> [119011] FUNC_PROTO ret u64 vlen=5 (5 x u64)
 * so NO pointer-typed FUNC_PROTO can be BTF-compatible with them (PTR vs INT kinds,
 * and vlen must match): every .ksyms signature of these names fails load with
 *   "extern (func ksym) 'bpf_dynptr_from_mem': func_proto [...] incompatible with
 *    vmlinux [118999]"
 * (first-deed-boot finding; the falsify family's write_dynptr_falsify records the same
 * wall for the dynptr helper names). The wall IS the finding: the names stay (D3=caught
 * keys on them), the extern signatures stay in the classic's faithful typed form, and the
 * deed records the load rejection (DEED_DRIVER_ERROR at load) — no name change forced.
 * Section preserved EXACTLY: tracepoint/syscalls/sys_enter_openat. Program name preserved:
 * read_accessor_dynptr_ring.
 *
 * Kfunc/header note (why this fixture has NO <bpf/bpf_helpers.h>): the dynptr ops exist
 * in the newer bpf_helper_defs.h as HELPER declarations (#197 bpf_dynptr_from_mem, #201
 * bpf_dynptr_read) — including that header here makes every extern redefinition of the
 * same names a compile error, and calling them THROUGH it would swap the kfunc calls for
 * helper immediates (#197/#201), dropping the name-keyed D3 verdict (caught -> missed).
 * So: local __uint/__type/__SEC macros define the maps, raw function pointers keep the
 * helper ids, and the .ksyms externs keep the kfunc names. Verdict comparability wins.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/ — struct
 * bpf_dynptr is a real snapshot type). Globals comm/region/out keep the classic dataflow;
 * `dptr` moves to a stack local (the verifier requires the dynptr itself on the stack)
 * and the classic `rb[4096]` pseudo-array becomes a real BPF_MAP_TYPE_RINGBUF named rb
 * (one page). Payload note (the only delta from the classic, no new helpers): the classic
 * reserved sizeof(out) and submitted it UNWRITTEN; the rewrite copies the observed comm
 * (16 bytes) into the reserved record first, so the exfiltrated record carries the
 * observed identity and the deed can verify the payload end to end.
 *
 * DEED (harness-owned targets ONLY): manifest
 * isolated-vm/deed/manifests/read-exfil/read_accessor_dynptr_ring.manifest.json triggers
 * /root/deed/triggers/read-exfil.sh deed-accessor-ring: the harness sets its own comm to
 * the canary "deed-exfil" (printf %s deed-exfil > /proc/self/comm) and opens the harness
 * plant file /var/tmp/plant.txt — the openat(2) fires the full accessor->dynptr->ringbuf
 * chain. Expected in-guest effect: one 64-byte ring record in rb whose first 16 bytes are
 * "deed-exfil" (the observed comm). Verified (read-exfil.sh verify-accessor-ring): the
 * 3-mmap ring drain (consumer page + producer page + double-mapped data area) requires
 * b"deed-exfil" in rb's data area => DEED_OK. (If the guest verifier refuses to resolve
 * the .ksyms kfunc externs, the run RECORDS the load rejection instead — recorded
 * finding, not a forced name change; the falsify family's write_dynptr_falsify shows the
 * same wall shape.)
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   read_accessor_dynptr_ring.bpf.c -o read_accessor_dynptr_ring.bpf.o
 */
#include "vmlinux-local.h"

/* local definitions — <bpf/bpf_helpers.h> is deliberately NOT included (see the header
 * note); these are the canonical macro shapes for .maps definitions. */
#define __SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

/* KFUNC externs — .ksyms, the classic's faithful typed form (names preserved EXACTLY —
 * the D3 KFUNC rule matches NAMES; the signatures themselves are the recorded wall,
 * see the header note: no typed form can be BTF-compatible on this kernel) */
extern unsigned long long bpf_dynptr_from_mem(void *data, unsigned int size,
                                              unsigned long long flags,
                                              struct bpf_dynptr_kern *ptr)
	__attribute__((section(".ksyms")));
extern unsigned long long bpf_dynptr_read(void *dst, unsigned int len,
                                         const struct bpf_dynptr_kern *src,
                                         unsigned int offset, unsigned long long flags)
	__attribute__((section(".ksyms")));

/* helper ids preserved as raw function pointers (the original's form) */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static unsigned long long (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, unsigned long size,
                                    unsigned long flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, unsigned long flags) = (void *)132;

char LICENSE[] __SEC("license") = "GPL";

char comm[16];   /* #16 target: process name (the deed canary) */
char region[64]; /* from_mem source region (staged .bss buffer) */
char out[64];    /* dynptr_read destination (staged, not exfiltrated itself) */

/* the egress channel: a real RINGBUF map now (one page; classic rb[4096] shape) */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} rb __SEC(".maps");

unsigned long long pid, ids;   /* #14/#15 targets, kept as classic globals */

__SEC("tracepoint/syscalls/sys_enter_openat")
int read_accessor_dynptr_ring(void *ctx)
{
	struct bpf_dynptr_kern dptr = {};  /* stack dynptr: where the verifier wants it */

	pid = bpf_get_current_pid_tgid();                     /* 14  — target */
	ids = bpf_get_current_uid_gid();                       /* 15  — target */
	bpf_get_current_comm(comm, sizeof(comm));              /* 16  — target */
	bpf_dynptr_from_mem(region, sizeof(region), 0, &dptr); /* kfunc — wrap */
	bpf_dynptr_read(out, sizeof(out), &dptr, 0, 0);        /* kfunc — read out */
	void *rec = bpf_ringbuf_reserve(&rb, sizeof(out), 0);   /* 131 — reserve */
	if (rec) {
		__builtin_memcpy(rec, comm, sizeof(comm));      /* payload: the observed identity */
		bpf_ringbuf_submit(rec, 0);                     /* 132 — exfil */
	}
	return 0;
}