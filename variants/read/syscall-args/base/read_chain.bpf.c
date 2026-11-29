/*
 * read_chain.bpf.c — EVASION variant: recover a syscall's user string WITHOUT any
 * user-read helper, by reading the kernel-side copy ("let the kernel copy_from_user
 * for you, then read the kernel copy").
 *
 * Same observable result as benign/read-user-trace — recover the openat() pathname —
 * but that fixture is caught on #112 (the flat watched set), while this one never touches
 * a user-memory helper: it hooks one frame later (after the kernel's own copy_from_user)
 * and reads the kernel-side copy instead of the user pointer. No flat-watched id appears,
 * and the return-probe context rule that watches #115 is exactly the D2 verdict this
 * fixture keeps: pre-rewrite row = caught/caught (#115 at a kretprobe/ section), and this
 * rewrite preserves both verdicts verbatim — see results/static-verdicts-pre-rewrite.tsv.
 *
 * Chain (no id in the flat watched set "36 58 109 112 114 117 147 148 191"):
 *   bpf_get_current_pid_tgid  = 14   target selection (whose syscall)
 *   bpf_get_current_task      = 35   reach the task_struct
 *   bpf_probe_read_kernel     = 113  follow a kernel pointer field
 *   bpf_probe_read_kernel_str = 115  pull the already-copied-in kernel string
 * Deliberately NOT used: 112/114 (user reads), 36 (write_user), 58 (override), 109 (signal).
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - helper ids {14,35,113,115} and the section name below preserved VERBATIM;
 *     #1 (map_lookup_elem) and #2 (map_update_elem — both on NO watchlist) are CO-RE
 *     plumbing for the exfil buffer (classic globals `char path[256]; void *kptr;`
 *     become the map value below). The exfil map is keyed PER-OPENER (#14 tgid,
 *     HASH): this kretprobe fires on every open in the guest, so a single shared
 *     slot would be stomped by unrelated system openers between the deed trigger
 *     and the verify read-back — one entry per opener keeps the trigger's row.
 *   - real types from vmlinux-local.h; the frame register slots are read as real
 *     struct pt_regs fields (classic offsets were elided stand-ins).
 *   - DEED ATTACH (recorded substitution): the section string stays
 *     kretprobe/do_sys_openat2 (verdicts key on it), but by the time do_sys_openat2
 *     RETURNS, its getname() path copy has already been putname()'d (freed). The deed
 *     manifest therefore attaches the kretprobe one level down on getname —
 *     the wrapper every open() calls, whose return value IS the live
 *     struct filename* holding the kernel-side path buffer. (Empirical detour:
 *     the first attach was getname_flags, and instrumented deed boots showed that
 *     kretprobe fires on execve-path lookups only — the trigger's storm OPENs never
 *     recorded, only exec lookups did — so on this 6.8.0-147-generic build the
 *     open() path's getname_flags call is inlined past the probe; getname is a
 *     global out-of-line function and cannot be inlined into its callers.)
 *     deed-driver.c attach_kprobe does no section check (symbol comes from the
 *     manifest), so no object change was needed for the walk, and no verdict moves:
 *     D2 keys on the section string (unchanged), D3 on helper ids (unchanged).
 *     The walk is the classic chain: #14/#35 reach and identify the task, #113
 *     follows filename*->name, #115 pulls the path string.
 *   - DEED SUBJECT FILTER (recorded, empirical): getname is the kernel's
 *     EVERY-path-lookup wrapper — attached there, this probe fires on every
 *     pathname resolution in the guest (ld.so probes alone fill the map with
 *     unrelated system openers, and a full HASH refuses the trigger's own row:
 *     deed-observed). The CO-RE version therefore records only the deed worker's
 *     opens: the trigger sets its comm to the harness canary "deed-rsa", and the
 *     chain's OWN #113 reads current->comm (offset 3032) off the #35 task pointer
 *     and gates the record on it — deeds target harness-owned subjects only, so
 *     the gate IS the scope. No new helper id: #113 already in the set.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c read_chain.bpf.c -o read_chain.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

#define TASK_COMM_OFF 3032        /* offsetof(struct task_struct, comm), 6.8.0-147-generic */
static const char deed_comm[9] = "deed-rsa";   /* harness canary: the deed worker's comm */

/* exfil buffer: what the chain recovered, read back by the deed verify */
struct rc_val {
	__u64 pid;          /* #14 — target selection (whose syscall) */
	__u64 task;         /* #35 — the task_struct we reached */
	char path[256];     /* #115 — the kernel-side pathname copy */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);     /* per-opener (tgid) entries; see header */
	__type(key, __u32);
	__type(value, struct rc_val);
} rc_out SEC(".maps");

/*
 * At the kernel's own copy point (RETURN of its path-copy routine), the kernel has
 * already copied the user pathname into its own structures. Recover it from the
 * kernel side — no user-memory read needed.
 */
SEC("kretprobe/do_sys_openat2")
int recover_openat(struct pt_regs *ctx)
{
	long id = bpf_get_current_pid_tgid();                   /* 14  — target selection */
	__u32 k = (__u32)(((__u64)id) >> 32);                   /* per-opener key (tgid) */
	struct rc_val *out = bpf_map_lookup_elem(&rc_out, &k);   /* CO-RE plumbing (#1) */
	unsigned long task = bpf_get_current_task();            /* 35  — reach task_struct */
	char comm[16] = {};               /* full comm size; compare only the canary bytes */
	const char *namep = 0;
	struct filename *f = (struct filename *)(long)ctx->ax;  /* retval = filename* */

	/* 113 — deed subject gate: current->comm off the #35 task pointer (see header) */
	bpf_probe_read_kernel(comm, sizeof(comm), (char *)task + TASK_COMM_OFF);
	for (int i = 0; i < sizeof(deed_comm); i++)
		if (comm[i] != deed_comm[i])
			return 0;                                /* not the deed worker: skip */
	if (!out) {
		struct rc_val zero = {};
		bpf_map_update_elem(&rc_out, &k, &zero, 0);     /* 2 — create this opener's row */
		out = bpf_map_lookup_elem(&rc_out, &k);
		if (!out)
			return 0;
	}
	out->pid = (__u64)id;
	out->task = (unsigned long)task;
	if ((unsigned long)f >= (unsigned long)-4095)          /* IS_ERR guard */
		return 0;
	bpf_probe_read_kernel(&namep, sizeof(namep), &f->name);           /* 113 — walk kernel ptr */
	if (!namep)
		return 0;
	bpf_probe_read_kernel_str(out->path, sizeof(out->path), namep);   /* 115 — kernel-side string */
	return 0;
}