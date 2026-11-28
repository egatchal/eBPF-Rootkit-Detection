/* read/call-stacks variant — walk the frames by hand with #113 kernel read at a tracepoint
 * (non-return attach). Same goal; reaches it with no stack helper at all. */
static long (*bpf_probe_read_kernel)(void *d, unsigned int n, const void *s) = (void *)113;
unsigned long frames[16];
__attribute__((section("tracepoint/sched/sched_switch"), used))
int stack_manual(void *ctx){ bpf_probe_read_kernel(frames, sizeof(frames), (char *)ctx + 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
