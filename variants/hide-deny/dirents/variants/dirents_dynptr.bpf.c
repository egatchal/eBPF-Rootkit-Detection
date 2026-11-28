/* hide-deny/dirents variant — overwrite a dirent to hide it via the bpf_dynptr_write kfunc
 * (no #36). Same goal; off the helper axis. (Runtime permission is the gated question.) */
extern int bpf_dynptr_from_mem(void *data, unsigned int size, unsigned long long flags, void *ptr)
  __attribute__((section(".ksyms")));
extern int bpf_dynptr_write(const void *dst, unsigned int off, void *src, unsigned int len,
  unsigned long long flags) __attribute__((section(".ksyms")));
char dirent[64], blank[64], dptr[16];
__attribute__((section("kprobe/filldir64"), used))
int dirents_dynptr(void *ctx){ bpf_dynptr_from_mem(dirent, sizeof(dirent), 0, dptr);
  bpf_dynptr_write(dptr, 0, blank, sizeof(blank), 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
