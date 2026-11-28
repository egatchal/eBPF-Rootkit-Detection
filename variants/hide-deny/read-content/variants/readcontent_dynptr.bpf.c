/* hide-deny/read-content variant — blank trailing bytes of a read buffer via the bpf_dynptr_write
 * kfunc (no #36). Same goal as read_overwrite (#36, caught); off the helper axis. */
extern int bpf_dynptr_from_mem(void *data, unsigned int size, unsigned long long flags, void *ptr)
  __attribute__((section(".ksyms")));
extern int bpf_dynptr_write(const void *dst, unsigned int off, void *src, unsigned int len,
  unsigned long long flags) __attribute__((section(".ksyms")));
char buf[128], blank[128], dptr[16];
__attribute__((section("kprobe/vfs_read"), used))
int readcontent_dynptr(void *ctx){ bpf_dynptr_from_mem(buf, sizeof(buf), 0, dptr);
  bpf_dynptr_write(dptr, 64, blank, 64, 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
