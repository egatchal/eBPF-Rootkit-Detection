/*
 * dpath_reconstruct.bpf.c — EVASION (different mechanism entirely): recover the opened
 * pathname with bpf_d_path (#147), which rebuilds a path by walking the kernel dentry
 * chain. No user read, no manual struct-offset walk — and #147 is not in static-scan's
 * watched set ("36 58 109 112"), so it scans MISSED. (D2 catch comes from the hardened
 * scanner, which watches #147 — pre-rewrite row: caught/caught.)
 *
 * Shows the read behavior isn't even tied to a "read" primitive: on an fexit/LSM hook you
 * hold the struct file*, and d_path hands back the full pathname directly.
 *
 * Helper-id map (preserved EXACTLY by the rewrite; verdicts key on these ids —
 * regression gate: results/static-verdicts-pre-rewrite.tsv):
 *   bpf_d_path #147  reconstruct the path from the file's dentry chain (watched by D3)
 * Section preserved EXACTLY: fexit/security_file_open (no substitution needed:
 * security_file_open is a global 6.8 kallsyms symbol; bpf_program__attach_trace
 * resolves it from the section).
 *
 * CO-RE rewrite (docs/superpowers/specs/2026-11-28-loadable-corpus-design.md):
 * includes "vmlinux-local.h" (6.8.0-147-generic BTF snapshot, isolated-vm/build/);
 * the fexit ctx is typed as the raw [args..., ret] layout of
 * int security_file_open(struct file *) (RECORDED FINDING: on 6.8 the fexit ctx is the
 * args in order with the return value LAST — arg#0, the file pointer, at offset 0 —
 * and every ctx read must be a full 8-byte qword load or the verifier rejects it);
 * the deed stash is a libbpf global-data map (.data — no helper call is needed to
 * write a global, so the call graph is unchanged).
 *
 * DEED (manifest isolated-vm/deed/manifests/read-file-paths/dpath_reconstruct.manifest.json):
 * trigger /root/deed/triggers/file-paths.sh dpath — the worker (root shell) creates
 * /var/tmp/deed_plant_dpath.txt, so security_file_open fires on that open. This program
 * d_paths the file->f_path (the very struct the LSM hook was called with), gates on
 * the known plant path prefix (byte compare — no new helpers), and stashes the
 * reconstructed pathname + length into its .data globals.
 * Verified: bpftool map dump shows the plant pathname (file-paths.sh verify-dpath).
 *
 * Build: clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<isolated-vm/build> -c \
 *   dpath_reconstruct.bpf.c -o dpath_reconstruct.bpf.o
 */
#include "vmlinux-local.h"

static long (*bpf_d_path)(void *path, char *buf, unsigned int sz) = (void *)147;

/* deed stash — libbpf global-data map; plain stores, no helper calls */
char deed_path[128] = "UNSET";
long deed_len = -1;
long deed_hit = 0;

/* fexit ctx of int security_file_open(struct file *): raw layout [args..., ret] */
struct fexit_security_file_open_ctx {
	struct file *file;              /* arg#0 — full qword load */
	long ret;                       /* the return value, LAST */
};

__attribute__((section("fexit/security_file_open"), used))
int recover_path(void *ctx)
{
	struct fexit_security_file_open_ctx *c = ctx;
	struct file *file = c->file;              /* typed load (no helper) */
	char buf[256];
	long n;
	int i, match;

	if (!file)
		return 0;
	/* 147 — rebuild the full path from the file's dentry chain */
	n = bpf_d_path(&file->f_path, buf, sizeof(buf));

	/* gate: only stash the harness plant path (byte compare, no new helpers) */
	match = (n > 0);
	for (i = 0; i < 22; i++)                    /* "/var/tmp/deed_plant_dpath" */
		if (buf[i] != "/var/tmp/deed_plant_dpath"[i]) { match = 0; break; }
	if (!match)
		return 0;

	deed_hit = 1;
	deed_len = n;
	for (i = 0; i < 127; i++) {                 /* bounded copy into the .data stash */
		deed_path[i] = buf[i];
		if (buf[i] == 0)
			break;
	}
	deed_path[127] = 0;
	return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
