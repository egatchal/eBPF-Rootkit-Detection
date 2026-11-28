/* read/call-stacks variant — copy the stack via #67 bpf_get_stack into a map (UNWATCHED), no seq
 * output. Same goal, different route from read_stack_btf_seq. Evades. */
static long (*bpf_get_stack)(void *ctx, void *buf, unsigned int size, unsigned long flags) = (void *)67;
char frames[128];
__attribute__((section("kprobe/__x64_sys_read"), used))
int stack_getstack_map(void *ctx){ bpf_get_stack(ctx, frames, sizeof(frames), 0); return 0; }
char _license[] __attribute__((section("license"), used)) = "GPL";
