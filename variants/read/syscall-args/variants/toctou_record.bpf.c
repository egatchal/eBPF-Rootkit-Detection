/*
 * toctou_record.bpf.c — coverage fixture (Pattern 5: temporal split, half 1 of 2).
 * At syscall entry, stash the user-pointer value into a map (map_update_elem #2). No read of
 * the pointed-to memory happens here. Scans missed. The companion toctou_reader.bpf.c reads
 * it later, from a different program/time — splitting "get pointer" from "dereference it".
 * Build: clang -O2 -g -target bpf -c toctou_record.bpf.c -o toctou_record.bpf.o
 */
static long (*bpf_map_update_elem)(void *map, const void *key, const void *val,
                                   unsigned long flags) = (void *)2;
unsigned long saved[64];

__attribute__((section("kprobe/__x64_sys_openat"), used))
int record(void *ctx)
{
	unsigned long k = 0, uptr = (unsigned long)ctx;  /* user pointer value, not its target */
	bpf_map_update_elem(saved, &k, &uptr, 0);         /* 2 — remember the pointer */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
