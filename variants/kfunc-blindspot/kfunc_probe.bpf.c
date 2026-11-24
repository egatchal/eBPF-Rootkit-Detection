// kfunc_probe.bpf.c — does the helper-based detector even SEE kfunc calls?
//
// Helpers are called by numeric ID in the `call` instruction's immediate, which is
// exactly what ebpfkit-monitor keys on. KFUNCS are different: they are kernel
// functions called via a BTF-relocated external symbol (src=PSEUDO_KFUNC, imm=-1
// until relocation), and they live in a `.ksyms` section — no helper ID at all.
//
// This program calls one ordinary helper (bpf_get_current_pid_tgid, as a control
// the detector SHOULD report) and two kfuncs. The question: what does the static
// helper-based detector do with it?
//
// Needs the arch include path (-I/usr/include/x86_64-linux-gnu) like the harness.

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* kfuncs declared as kernel-symbol externs (BTF-resolved, not helper IDs) */
extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;

SEC("kprobe/do_nanosleep")
int probe(void *ctx)
{
    __u64 pid = bpf_get_current_pid_tgid();   /* helper 14 — control */
    bpf_rcu_read_lock();                        /* kfunc */
    bpf_rcu_read_unlock();                      /* kfunc */
    return (int)pid;
}
