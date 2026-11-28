/*
 * zerocall_fexit.bpf.c — EVASION (NO helper, NO call): recover kernel-side data with
 * direct typed loads instead of any read helper. The strongest result against a helper-set
 * scanner: there is no call instruction at all to flag.
 *
 * On an fentry/fexit (or BTF-enabled) program, following a typed kernel pointer is compiled
 * by CO-RE into ordinary BPF_LDX loads — NOT a bpf_probe_read* helper call. So a program
 * that walks task_struct to the kernel-side copied pathname emits only loads. static-scan,
 * which keys on 0x85 call insns, sees "(no calls)" and reports 0 flagged helpers -> MISSED.
 *
 * Modeled here classic-style with direct pointer dereferences (the two-hop walk a real CO-RE
 * fexit program would do); the globals force the loads to be emitted (not dead-code removed).
 * Build: clang -O2 -g -target bpf -c zerocall_fexit.bpf.c -o zerocall_fexit.bpf.o
 */

unsigned long leaked;
unsigned long sink;

__attribute__((section("fexit/do_sys_openat2"), used))
int recover_openat(void *ctx)
{
	/* direct kernel-pointer follows -> LDX loads, zero helper calls */
	volatile unsigned long *p = (volatile unsigned long *)ctx;
	unsigned long task = p[0];                          /* load 1 */
	unsigned long name = ((volatile unsigned long *)task)[1];  /* load 2 */
	leaked = name;
	sink = p[2];
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
