/*
 * iter_seq.bpf.c — coverage fixture (Pattern 4: iterator read + seq output, double blind spot).
 * A bpf_iter/task program reads each task's fields via direct typed loads (CO-RE -> LDX, no
 * read helper) and emits them with bpf_seq_write #127 (not an exfil-channel helper the D3
 * output rule enumerates... it is: #127 IS on the D3 output list — hence this fixture's
 * D3=caught row). Scans show only #127 -> D2 missed, D3 caught.
 * Point: this defeats BOTH the read-helper axis (no read helper) and the exfil-helper axis
 * (no ringbuf/perf) at once — neither axis' rule sees a read; only the widened output list
 * catches it.
 *
 * Helper-id map (preserved EXACTLY by the rewrite — the wrapper in bpf/bpf_helpers.h emits
 * the same call immediate; pre-rewrite row: D2=missed D3=caught):
 *   bpf_seq_write #127   emit the typed-loaded datum via the iterator's seq_file
 * and nothing else. Section preserved EXACTLY: iter/task. Program name preserved: dump.
 *
 * Loadable CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/) +
 * <bpf/bpf_helpers.h>; the typed load stays the classic volatile scalar load off the
 * iterator ctx (offset 8, inside struct bpf_iter_task's __u64 __opaque[3] window — the
 * 2021-era fixture never named the field, and the rewrite does not either), and the datum
 * lands in the global `leaked` (.bss) before being written to the seq_file.
 *
 * RECORDED FINDING (deed-driver wall, loadable corpus): this fixture has no
 * DEED_VERIFIED run — its manifest (isolated-vm/deed/manifests/read-exfil/
 * iter_seq.manifest.json) exists to RECORD the driver's verbatim rejection. The
 * deed-driver supports NO bpf_iter attach type at all
 * (isolated-vm/deed/manifest.schema.json attach.type enum: kprobe/kretprobe/tracepoint/
 * raw_tp/fentry/fexit/lsm/tc; deed-driver.c has no bpf_iter_create plumbing). The
 * seq_file channel (#127) is therefore unreachable by the deed driver: an iter program's
 * seq output can only be drained through an iterator fd (bpftool iter pin + cat), which
 * the driver never creates. Per the brief ("Fixture whose deed can't fire on stock kernel =
 * recorded finding, not a forced name change"), the section iter/task, the program name
 * dump and the #127 call are all left EXACTLY as-is; the finding is the record. This is
 * the same shape of recorded rejection as the falsify family's seq_inject (whose seq
 * argument cannot even typecheck from a kprobe): the seq_file content path exists, but
 * only where a BPF iterator already owns the seq_file.
 *
 * Build (succeeds; LOAD also succeeds — the driver just cannot attach it):
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *     iter_seq.bpf.c -o iter_seq.bpf.o
 */
#include "vmlinux-local.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

__u64 leaked;   /* the typed-loaded datum, before the seq write */

__attribute__((section("iter/task"), used))
int dump(void *ctx)
{
	/* direct typed loads a real iterator does over task fields -> LDX, zero read helper */
	volatile unsigned long *p = (volatile unsigned long *)ctx;
	leaked = p[1];
	bpf_seq_write((void *)ctx, &leaked, sizeof(leaked));   /* 127 — emit via seq file */
	return 0;
}