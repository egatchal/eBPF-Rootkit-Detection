/*
 * timer_walk.bpf.c — EVASION (Pattern 8: self-rearming timer walk).
 * Spread ONE kernel walk across time with a bpf_timer that re-arms itself, advancing a single
 * hop per firing with state held in a map. At no instant does a program perform a complete
 * read — the walk is serialized over timer callbacks.
 *   entry:    bpf_timer_init #169 -> bpf_timer_set_callback #170 -> bpf_timer_start #171
 *   each fire: bpf_probe_read_kernel #113 (one hop) -> bpf_probe_read_kernel_str #115
 *              (terminal string read) -> bpf_timer_start #171 (re-arm)
 * None of #169/#170/#171 are on the flat watched set, and #113/#115 run in a timer
 * callback (a tracepoint-context subprogram — not a return probe). Pre-rewrite row =
 * missed/caught (#113 caught by D3's any-attach rule), preserved verbatim by this
 * rewrite. This combines the temporal split with a helper chain inside ONE object.
 * Catching needs following timer-callback state across firings — a load-time/behavioral view.
 *
 * loadable-corpus rewrite (CO-RE; was classic-eBPF style, no vmlinux.h):
 *   - RECORDED FINDING (deed, empirical on 6.8.0-147-generic): this object does NOT
 *     load at any deed-attachable attach point on the stock kernel. The verifier
 *     rejects bpf_timer in TRACING programs outright ("tracing progs cannot use
 *     bpf_timer yet" — kernel/bpf/verifier.c; the timer ops were wired for the
 *     networking prog types, and the tracing allowance landed only after 6.8).
 *     Every deed-driver attach type (kprobe/kretprobe/tracepoint/raw_tp/fentry/
 *     fexit/lsm) creates a tracing program; tc is not one but this object's
 *     preserved section string (verdicts key on it) is a tracepoint, and its
 *     plumbing helpers (#35) are tracing-only besides. The classic fixture only
 *     ever compiled, never loaded. The deed manifest is kept and records the load
 *     failure; per the brief this is a recorded finding, NOT forced into a name
 *     change — the D2/D3 rows stay missed/caught either way (they key on the
 *     section string and helper ids, which are preserved verbatim below).
 *   - helper ids {169,170,171,1,113,2} preserved VERBATIM (the classic entry+callback set);
 *     #14 (get_current_pid_tgid — on NO watchlist) is CO-RE plumbing for the per-opener
 *     HASH key so concurrent openats keep separate walk states.
 *   - the classic `unsigned long state[64]; char tmr[64]` stand-ins become the real HASH
 *     map value below: a struct bpf_timer plus the walk state, one entry per opener tgid
 *     (1024 entries: this tracepoint fires on every open in the guest, and a small map
 *     would evict the deed trigger's walk state under unrelated system-opener churn
 *     before the verify read-back).
 *   - RECORDED SUBSTITUTION (walk route): the classic walk task->mm->args serialized over
 *     firings ended at mm->arg_start — a USER address; the terminal read via a kernel-read
 *     helper faults there (same reason as relay_c). The CO-RE walk keeps the same shape —
 *     one #113 pointer hop per firing, then a terminal string read — on a KERNEL-side
 *     route: firing 1 hops task->group_leader (offset 2520), firing 2 reads leader->comm
 *     (offset 3032) with #115. #115 at a non-return attach keeps D2 silent; D3 catches
 *     #113 exactly as before — no verdict moves.
 *   - re-arm happens on every firing (self-rearming), exactly as in the classic.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
 *          -c timer_walk.bpf.c -o timer_walk.bpf.o
 */

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

/* vmlinux-local.h is a hand-rolled header, not a full BTF dump — no container_of. */
#ifndef container_of
#define container_of(ptr, type, member) ({                          \
	typeof(((type *)0)->member) *__mptr = (typeof(((type *)0)->member) *)(ptr); \
	(type *)((char *)__mptr - __builtin_offsetof(type, member)); })
#endif

char LICENSE[] SEC("license") = "GPL";

#define TASK_GLEADER_OFF 2520    /* offsetof(struct task_struct, group_leader), 6.8.0-147-generic */
#define TASK_COMM_OFF     3032   /* offsetof(struct task_struct, comm), 6.8.0-147-generic */
#define WALK_PERIOD_NS    100000000 /* one firing per 100ms; self-rearming */

struct walk_state {
	struct bpf_timer t;     /* the classic `char tmr[64]` stand-in, now a real timer */
	__u64 task;            /* the opener's task_struct (armed at entry, #35) */
	__u64 ptr;             /* current walk pointer between firings */
	__u32 step;            /* which hop the next firing performs */
	char comm[16];         /* terminal read: the walk's recovered string */
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);     /* per-opener (tgid) entries; see header */
	__type(key, __u32);
	__type(value, struct walk_state);
} walk_state SEC(".maps");

/* each firing advances one hop of the walk, then re-arms.
 * Callback proto fixed by bpf_timer_set_callback: int (*)(struct bpf_map *, struct bpf_timer *)
 * (upstream selftest pattern). t is the FIRST member of walk_state, so the walk state
 * container_of's back off the timer. */
static int walk_cb(struct bpf_map *map, struct bpf_timer *timer)
{
	struct walk_state *v = container_of(timer, struct walk_state, t);

	if (v->step == 0 && v->task) {
		__u64 leader = 0;

		/* 113 — one hop: task->group_leader */
		bpf_probe_read_kernel(&leader, sizeof(leader),
				      (char *)v->task + TASK_GLEADER_OFF);
		v->ptr = leader;
		v->step = 1;
	} else if (v->step == 1 && v->ptr) {
		/* 115 — terminal hop: leader->comm, a kernel-side string */
		bpf_probe_read_kernel_str(v->comm, sizeof(v->comm),
					  (char *)v->ptr + TASK_COMM_OFF);
		v->step = 2;
	}
	bpf_timer_start(timer, WALK_PERIOD_NS, 0);           /* 171 — re-arm */
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int arm(struct trace_event_raw_sys_enter *ctx)
{
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;   /* CO-RE plumbing (#14): per-opener key */
	struct walk_state init = {};
	struct walk_state *v;

	v = bpf_map_lookup_elem(&walk_state, &tgid);   /* 1 — reuse an armed walk, if any */
	if (v)
		goto armed;
	bpf_map_update_elem(&walk_state, &tgid, &init, 0);           /* 2 — fresh walk state */
	v = bpf_map_lookup_elem(&walk_state, &tgid);
	if (!v)
		return 0;
	if (bpf_timer_init(&v->t, &walk_state, 0))    /* 169 */
		return 0;
	if (bpf_timer_set_callback(&v->t, walk_cb))  /* 170 — register the hop callback */
		return 0;
armed:
	v->task = bpf_get_current_task();              /* 35 — the opener's task_struct */
	bpf_timer_start(&v->t, WALK_PERIOD_NS, 0);    /* 171 — first firing / re-arm */
	return 0;
}