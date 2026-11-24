// probe_wall.bpf.c — TEST 1: the kernel-memory-write wall.
//
// Strategy 1 for falsify-file-read is "don't overwrite the victim's buffer;
// instead change what the kernel READS, so the kernel's own copy delivers
// attacker bytes." Reaching that means changing the *source* of the read — the
// fd it resolves to, the file offset, or the kernel-side data buffer / page
// cache. Every one of those lives in KERNEL memory.
//
// eBPF has exactly one helper that writes memory outside its own sandbox:
// bpf_probe_write_user (the flagged helper we are trying to avoid). It has NO
// helper that writes arbitrary kernel memory. So the only way to even express
// "change the kernel-side source" is a direct store through a pointer — which
// the verifier forbids.
//
// This program attempts that store. Expected outcome: the verifier REJECTS the
// load. That rejection is the evidence that Levers A/B of Strategy 1 are closed:
// eBPF cannot redirect a read by writing kernel memory.
//
// No vmlinux.h / BTF needed: the sys_enter_read tracepoint ABI is declared
// inline (same style as ../harness/falsify.bpf.c).

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct sys_enter_read_ctx {
    unsigned long long _pad;    // struct trace_entry (8 bytes)
    long               id;      // syscall nr
    unsigned long      args[6]; // args[0]=fd, args[1]=buf, args[2]=count
};

SEC("tracepoint/syscalls/sys_enter_read")
int redirect_source(struct sys_enter_read_ctx *ctx)
{
    // Pretend args[0] is (or points near) a kernel-side address we located by
    // reading kernel structures — something eBPF *can* do with the read-side
    // helpers. We now try to WRITE there to repoint/forge the read's source.
    // `volatile` keeps the store from being optimized away so it reaches the
    // verifier. The verifier rejects a store through a scalar-derived pointer:
    // eBPF cannot write kernel memory at all.
    volatile unsigned long *kaddr = (volatile unsigned long *)ctx->args[0];
    *kaddr = 0;   // <-- expected verifier rejection; this is the wall.
    return 0;
}
