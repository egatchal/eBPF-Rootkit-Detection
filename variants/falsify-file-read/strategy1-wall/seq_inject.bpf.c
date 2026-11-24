// seq_inject.bpf.c — TEST 2: an unflagged content-injection path exists.
//
// Strategy 1 reframe (1): a BPF program CAN produce the exact bytes a user-space
// read() returns WITHOUT bpf_probe_write_user — by writing into a seq_file via
// bpf_seq_write / bpf_seq_printf. That is the mechanism behind bpf_iter programs
// and bpffs reads: user space read()s an iterator fd, and the kernel copies out
// whatever the BPF program wrote to the seq_file. The attacker fully controls
// those bytes using helpers the detector does not watch.
//
// This object exists ONLY for static analysis (it is not required to load). It
// shows the detector that the content helpers (BpfSeqWrite / BpfSeqPrintf) are
// present while BpfProbeWriteUser is ABSENT — i.e. a
// `prog --helper BpfProbeWriteUser` query MISSES it.
//
// IMPORTANT caveat (why this is not a full evasion): this only controls bytes
// for a reader that is ALREADY reading a BPF-backed fd. Getting an untouched
// victim's read() of a real file to hit such an fd is the same source-redirect
// that probe_wall.bpf.c proves the verifier walls off. So this is half of a
// Strategy-1 chain whose other half has no in-eBPF primitive.
//
// Classic-style helper declarations (pointers to kernel helper IDs) so no
// kernel headers / vmlinux.h are needed — same approach as
// ../../../detectors/fixtures/demo.bpf.c. IDs are from the kernel bpf_func_id
// enum, mirrored in ../../../detectors/ebpfkit-monitor/pkg/model/const.go:
//   bpf_seq_write  = 127  (BpfSeqWrite)
//   bpf_seq_printf = 126  (BpfSeqPrintf)

static long (*bpf_seq_write)(void *seq, const void *data,
                             unsigned int len) = (void *)127;
static long (*bpf_seq_printf)(void *seq, const char *fmt, unsigned int fmt_size,
                              const void *data, unsigned int data_len) = (void *)126;

char injected[] = "FAKE-INJECTED-VIA-SEQ";
char fmt[] = "%s\n";

// The real content path is a bpf_iter program (SEC "iter/task"), but the detector
// vendors a 2021-era ELF loader that only classifies *recognized* section prefixes
// as programs — it skips "iter/*" and would report 0 programs. The detector only
// ever inspects the helper `call` immediates, which are identical regardless of
// section, so this static-analysis object uses a recognized prefix ("kprobe/") to
// make the program visible. No vmlinux.h: the seq_file is reached generically.
__attribute__((section("kprobe/seq_inject"), used))
int dump_task(void *ctx)
{
    void *meta = *(void **)ctx;     // bpf_iter_meta*
    void *seq  = *(void **)meta;    // meta->seq (seq_file*)

    // Attacker-controlled bytes surfaced to the reader — no probe_write_user:
    bpf_seq_write(seq, injected, sizeof(injected));
    bpf_seq_printf(seq, fmt, sizeof(fmt), injected, sizeof(injected));
    return 0;
}

char _license[] __attribute__((section("license"), used)) = "GPL";
