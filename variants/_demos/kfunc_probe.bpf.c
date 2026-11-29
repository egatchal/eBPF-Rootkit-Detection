// kfunc_probe.bpf.c — does the helper-based detector even SEE kfunc calls?
//
// Helpers are called by numeric ID in the `call` instruction's immediate, which is
// exactly what ebpfkit-monitor keys on. KFUNCS are different: they are kernel
// functions called via a BTF-relocated external symbol (src=PSEUDO_KFUNC, imm=-1
// until relocation), and they live in a `.ksyms` section — no helper ID at all.
//
// This program calls one ordinary helper (bpf_get_current_pid_tgid, helper 14 — the
// control the detector SHOULD report) and two kfuncs. The static helper-based
// detector (D2/D3) reports exactly that: helper #14 listed, the two kfuncs listed as
// `kfunc/extern call: <symbol> (undefined symbol; not a helper)` — and NO flag:
// 14 is unwatched, and bpf_rcu_read_lock/unlock are not in D3's kfunc-capability
// watch set {bpf_dynptr_write, bpf_dynptr_from_mem, bpf_task_from_pid}.
// Pre-rewrite row (results/static-verdicts-pre-rewrite.tsv): D2=missed / D3=missed;
// this rewrite preserves both verdicts verbatim.
//
// loadable-corpus rewrite (CO-RE): `#include "vmlinux-local.h"` FIRST (the committed
// 6.8 BTF snapshot). Name-keyed content preserved EXACTLY: the single helper call
// (#14), the kfunc names bpf_rcu_read_lock / bpf_rcu_read_unlock (real signatures —
// both take void), the section string `kprobe/do_nanosleep`, the program name
// `probe`, license GPL. No map and no deed: the _demos are OUTSIDE the deed corpus
// (no manifest); the object loads if the guest kernel's kfunc allowlist permits the
// rcu kfuncs at a kprobe (tracing) attach — not deed-verified, by design.
//
// Empirical note (recorded by the family rewrites): BPF helpers are NOT kfuncs — a
// `.ksyms` extern works only for real kernel functions present in the running
// kernel's BTF, which bpf_rcu_read_lock/unlock are.
//
// Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> \
//          -c kfunc_probe.bpf.c -o kfunc_probe.bpf.o

#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* kfuncs declared as kernel-symbol externs (BTF-resolved, not helper IDs) */
extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;

SEC("kprobe/do_nanosleep")
int probe(void *ctx)
{
	__u64 pid = bpf_get_current_pid_tgid();   /* helper 14 — control */
	bpf_rcu_read_lock();                      /* kfunc */
	bpf_rcu_read_unlock();                    /* kfunc */
	return (int)pid;
}
