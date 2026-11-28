/* read/file-paths variant — recover the path with direct typed loads, NO helper call at all.
 * Unreachable by any helper rule (scans "(no calls)"). Offsets elided. */
char path[256];
__attribute__((section("fexit/do_sys_openat2"), used))
int path_typed(void *ctx){ char *p = *(char **)((char *)ctx + 0);
  for (int i = 0; i < 256; i++) path[i] = p[i]; return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
