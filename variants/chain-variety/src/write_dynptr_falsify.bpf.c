/*
 * write_dynptr_falsify.bpf.c — BEHAVIOR: falsify (WRITE user memory) WITHOUT bpf_probe_write_user.
 * The project's write-wall result is that falsification needs bpf_probe_write_user #36, the
 * watched helper. This chain tests an alternate WRITE primitive: the dynptr kfuncs.
 *   bpf_get_current_pid_tgid #14      target: pid
 *   bpf_dynptr_from_mem [kfunc]       wrap the victim buffer in a dynptr (no helper id)
 *   bpf_dynptr_write    [kfunc]       overwrite its bytes (no helper id)  <- the write
 *   bpf_map_update_elem #2            stage the forged content
 * static-scan sees only #14/#2 and two kfuncs reported as non-helpers — NO #36. Scans missed.
 * Point: #36 is the one watched write primitive, but bpf_dynptr_write is a kfunc with no id, so
 * a watchlist built around #36 does not see this write. (Whether the verifier/kernel actually
 * permits this write is the separate GATED load-time question; the static scanner cannot see it
 * either way.) Classic-eBPF style; dynptr kfuncs via inline .ksyms externs. Offsets elided.
 * Build: clang -O2 -g -target bpf -c write_dynptr_falsify.bpf.c -o write_dynptr_falsify.bpf.o
 */
extern int bpf_dynptr_from_mem(void *data, unsigned int size, unsigned long long flags,
                               void *ptr) __attribute__((section(".ksyms")));
extern int bpf_dynptr_write(const void *dst, unsigned int offset, void *src,
                            unsigned int len, unsigned long long flags)
                            __attribute__((section(".ksyms")));

static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;

char victim[64], forged[64], dptr[16];
unsigned long stage[64];

__attribute__((section("kprobe/vfs_read"), used))
int write_dynptr_falsify(void *ctx)
{
	unsigned long k = 0;
	unsigned long long pid = bpf_get_current_pid_tgid();       /* 14  — target */
	bpf_dynptr_from_mem(victim, sizeof(victim), 0, dptr);     /* kfunc — wrap buffer */
	bpf_dynptr_write(dptr, 0, forged, sizeof(forged), 0);    /* kfunc — overwrite (no #36) */
	bpf_map_update_elem(stage, &k, forged, 0);               /* 2   — stage forged content */
	return (int)pid;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
