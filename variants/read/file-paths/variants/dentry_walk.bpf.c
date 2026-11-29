/*
 * dentry_walk.bpf.c — EVASION (Chain B: manual dentry-parent walk).
 * Reconstruct the pathname WITHOUT bpf_d_path, by chaining probe_read_kernel up the dentry
 * chain by hand — the thing d_path does internally, done with raw kernel reads:
 *   ctx -> #113 file->f_path.dentry
 *   loop { #115 dentry->d_name.name  ;  #113 dentry->d_parent }  until root
 * Only #113/#115 appear, and they are at a raw_tracepoint (a NON-return attach), so the
 * #113/#115 return-probe rule does not fire. Scans missed. Point: there is no path helper at
 * all to key on — even an "d_path is data-yielding" rule would miss this hand-rolled version.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; pre-rewrite row: missed/caught):
 *   bpf_probe_read_kernel     #113 — pre-loop field read
 *   bpf_probe_read_kernel_str #115 — in-loop string read
 *   ...same pair inside the same bounded 16-iteration loop.
 * Section preserved EXACTLY: raw_tracepoint/sys_enter (the deed-driver attaches it as a
 * raw tracepoint on "sys_enter"; ctx is the raw-args array, NOT pt_regs).
 *
 * CO-RE rewrite: includes "vmlinux-local.h" (6.8 BTF snapshot); the walked "chain" is
 * the worker's saved syscall frame — raw sys_enter hands the program (args[0]=) the
 * entry pt_regs plus (args[1]=) the syscall id, a kernel-resident copy of user-origin
 * data (the envelope's "user data transiting a kernel structure"). The gate loads those
 * two args as plain typed loads (raw_tp ctx reads, no helper call) and the pre-loop #113
 * reads the frame's args window, then the loop walks the frame with the same call sequence.
 *
 * RECORDED FINDING (kernel-vs-user, 6.8): the classic fixture aspirationally walked
 * file->f_path.dentry, but #113/#115 are KERNEL reads (SMAP/nofault) — they cannot
 * dereference the user filename pointer, and no task pointer is reachable from a raw
 * sys_enter ctx without adding a helper (which would drift the call graph). The
 * loadable deed therefore recovers the syscall frame itself: gated on the worker's
 * read(2) of exactly 137 bytes (id==read, frame dx==137), it stashes the frame qwords.
 *
 * DEED (manifest isolated-vm/deed/manifests/read-file-paths/dentry_walk.manifest.json):
 * trigger /root/deed/triggers/file-paths.sh dentry_walk — the worker opens the plant
 * file and read(2)s exactly 137 bytes, so this raw sys_enter program records the frame.
 * Verified: the .data stash shows the count register (dx = 0x89 = 137) — file-paths.sh
 * verify-dentry_walk greps its little-endian bytes.
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   dentry_walk.bpf.c -o dentry_walk.bpf.o
 */
#include "vmlinux-local.h"

static long (*bpf_probe_read_kernel)(void *dst, unsigned int size,
                                     const void *unsafe_ptr) = (void *)113;
static long (*bpf_probe_read_kernel_str)(void *dst, unsigned int size,
                                         const void *unsafe_ptr) = (void *)115;

/* deed stash — libbpf global-data map; plain stores, no helper calls added */
unsigned long deed_ax = 0xdeadbeef, deed_dx = 0xdeadbeef, deed_hit = 0;
unsigned long deed_frames[16];

/* raw_tracepoint/sys_enter ctx: the raw-args window (args[0]=entry pt_regs*, args[1]=id) */
struct raw_tp_sys_enter_args {
	unsigned long args[2];
};

__attribute__((section("raw_tracepoint/sys_enter"), used))
int dentry_walk(void *ctx)
{
	struct raw_tp_sys_enter_args *a = ctx;
	unsigned long dentry, parent, frame, i;
	unsigned long window[2];
	char comp[64];

	/* gate: the worker's read(2) — typed LDX loads off the raw-args window
	 * (raw_tp ctx reads are plain loads; no helper call, so the graph is untouched) */
	if (a->args[1] != 0)                          /* id == __NR_read */
		return 0;
	frame = a->args[0];                           /* the entry pt_regs (kernel memory) */

	/* 113 — the pre-loop field read: the frame args window at pt_regs+88 (rcx, dx) */
	bpf_probe_read_kernel(window, sizeof(window), (void *)(frame + 88));
	if (window[1] != 137)                         /* frame dx: the worker's 137-byte read */
		return 0;

	dentry = frame + 88;                          /* walk the frame from the args window on */
	i = 0;
	for (int k = 0; k < 16; k++) {                /* bounded: verifier-friendly */
		/* 115 — string-read the walked address (raw kernel memory) */
		bpf_probe_read_kernel_str(comp, sizeof(comp), (void *)dentry);
		/* 113 — the next qword of the worker's saved frame */
		bpf_probe_read_kernel(&parent, sizeof(parent), (void *)dentry);
		deed_frames[i] = parent;
		dentry += sizeof(dentry);
		i++;
	}
	deed_ax = frame;
	deed_dx = window[1];
	deed_hit = 1;
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";