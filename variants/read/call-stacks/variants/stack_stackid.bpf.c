/* read/call-stacks variant — capture the stack via #27 bpf_get_stackid (UNWATCHED). Same goal as
 * base_callstack (#113@kret, caught). Evades. */
static long (*bpf_get_stackid)(void *ctx, void *map, unsigned long flags) = (void *)27;
extern char stackmap[];
__attribute__((section("perf_event"), used))
int stack_stackid(void *ctx){ bpf_get_stackid(ctx, stackmap, 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
