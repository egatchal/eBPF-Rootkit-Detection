/*
 * ns_target_frontend.bpf.c — EVASION (Chain F: namespaced-targeting front-end).
 * A multi-helper TARGET-SELECTION chain prepended to a read, built entirely from benign-looking
 * metric helpers so the program reads like per-container telemetry:
 *   bpf_get_ns_current_pid_tgid #120   namespace-aware pid (which container)
 *   bpf_get_current_comm        #16    process name
 *   bpf_get_current_cgroup_id   #80    cgroup / container id
 *   [gate: only proceed for the chosen target]
 *   bpf_probe_read_kernel       #113   the actual read, once selected
 * None of #120/#16/#80/#113 are on static-scan's set, and #113 is at a tracepoint (non-return),
 * so nothing fires. Scans missed. Point: the chaining here is in the TARGETING — the front-end
 * gives the program a plausible benign cover story while gating a kernel read. Static-analysis
 * fixture: offsets elided; SEQUENCE is the point.
 * Build: clang -O2 -g -target bpf -c ns_target_frontend.bpf.c -o ns_target_frontend.bpf.o
 */
static long (*bpf_get_ns_current_pid_tgid)(unsigned long dev, unsigned long ino,
                                           void *nsdata, unsigned int size) = (void *)120;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static unsigned long (*bpf_get_current_cgroup_id)(void) = (void *)80;
static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;

char comm[16];
unsigned long nsinfo[2], cgid, leaked;
const volatile unsigned long target_cgid = 0;   /* loader-provided; see rodata_param idea */

__attribute__((section("tracepoint/syscalls/sys_enter_openat"), used))
int ns_target(void *ctx)
{
	bpf_get_ns_current_pid_tgid(0, 0, nsinfo, sizeof(nsinfo)); /* 120 — ns pid */
	bpf_get_current_comm(comm, sizeof(comm));                  /* 16  — comm */
	cgid = bpf_get_current_cgroup_id();                        /* 80  — cgroup id */
	if (cgid != target_cgid)                                   /* gate on chosen target */
		return 0;
	bpf_probe_read_kernel(&leaked, sizeof(leaked), ctx);       /* 113 — selected read */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
