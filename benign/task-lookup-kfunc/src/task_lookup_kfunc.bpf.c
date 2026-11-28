/*
 * task_lookup_kfunc.bpf.c — BENIGN task lookup via the acquire/release kfuncs.
 *
 * Legitimate use: resolve a pid to its task_struct with the bpf_task_from_pid kfunc, use it for
 * accounting, then return the reference with bpf_task_release — the correct, refcount-safe way to
 * touch a task from BPF, used by scheduler tooling and process-accounting programs. It looks up a
 * task by a pid it was given; it reads no user memory and modifies nothing.
 *
 * Why it belongs in the benign suite: the acquisition is a KFUNC (bpf_task_from_pid), carrying a
 * BTF id, not a helper id — exactly the primitive the malicious
 * `variants/deep-read-chains/kfunc_acquire_read` uses to hide the acquisition half of a read
 * chain below a helper-ID scanner. Benign mirror of "acquire via kfunc."
 *
 * Measurement role: current detectors do NOT flag it (kfuncs have no helper id; static-scan
 * reports them as "undefined symbol; not a helper") — 0 FP. The proposed Stage-3
 * **kfunc-capability rule** ("treat bpf_task_from_pid / dynptr kfuncs as acquire/write
 * primitives") WOULD flag it. This is that rule's false-positive probe: the same kfuncs have
 * ordinary legitimate uses, so reasoning about kfunc capability must grapple with intent.
 *
 * Classic-eBPF style; kfuncs via inline .ksyms externs (same pattern as
 * variants/chain-variety/write_dynptr_falsify). No vmlinux.h.
 * Build: clang -O2 -g -target bpf -c task_lookup_kfunc.bpf.c -o task_lookup_kfunc.bpf.o
 */
extern void *bpf_task_from_pid(int pid) __attribute__((section(".ksyms")));
extern void bpf_task_release(void *task) __attribute__((section(".ksyms")));

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;

extern char accounting_map[];   /* loader-provided; layout elided */

__attribute__((section("kprobe/finish_task_switch"), used))
int task_lookup_kfunc(void *ctx)
{
	int pid = bpf_get_current_pid_tgid() >> 32;    /* 14 — our own pid */
	void *t = bpf_task_from_pid(pid);               /* kfunc — acquire a ref */
	if (!t)
		return 0;
	unsigned int key = 0, one = 1;
	bpf_map_update_elem(accounting_map, &key, &one, 0);   /* 2 — bump an accounting counter */
	bpf_task_release(t);                             /* kfunc — release the ref */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
