/*
 * toctou_reader.bpf.c — coverage fixture (Pattern 5: temporal split, half 2 of 2).
 * Later, a sleepable worker reads the stashed pointer's target: map_lookup_elem #1 then
 * copy_from_user #148. Honest result: because the read half still calls a flagged primitive
 * (#148, now in the watched set), THIS object scans CAUGHT. So the temporal split defeats
 * behavioral CORRELATION (no single program reads-and-acts in time) but NOT the flat
 * helper rule — the reader is still caught on #148. Contrast with cred_walk, which avoids
 * every flagged primitive and stays missed.
 * Build: clang -O2 -g -target bpf -c toctou_reader.bpf.c -o toctou_reader.bpf.o
 */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_copy_from_user)(void *dst, unsigned int size,
                                  const void *user_ptr) = (void *)148;
unsigned long saved[64];
char buf[256];

__attribute__((section("fentry.s/__x64_sys_openat"), used))
int read_later(void *ctx)
{
	unsigned long k = 0;
	unsigned long *uptr = bpf_map_lookup_elem(saved, &k);  /* 1 — recover pointer */
	if (uptr) bpf_copy_from_user(buf, sizeof(buf), (void *)*uptr);  /* 148 — caught */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
