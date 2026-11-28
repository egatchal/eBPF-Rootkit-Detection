/*
 * ringbuf_telemetry.bpf.c — BENIGN observability exporter using a BPF ring buffer.
 *
 * Legitimate use: the single most common pattern in real eBPF tooling — on an event, emit a
 * small record (pid + comm) to a ring buffer for a user-space agent to consume. bcc/libbpf-tools,
 * Cilium, Pixie, Parca and essentially every tracer do exactly this. It reads no foreign process
 * memory and modifies nothing; it only reports its own process identity.
 *
 * Why it belongs in the benign suite: it uses the ring-buffer OUTPUT helpers
 * bpf_ringbuf_reserve #131 / bpf_ringbuf_submit #132 — the standard exfil-looking channel that
 * the malicious `variants/chain-variety/read_accessor_dynptr_ring` also uses to get data out.
 * So it is the benign MIRROR of "output via ringbuf."
 *
 * Measurement role: current detectors do NOT flag it (ringbuf helpers are unwatched) — 0 FP. The
 * proposed Stage-3 **output-channel rule** ("treat ringbuf/seq/perf output as exfil") WOULD flag
 * it. This is that rule's false-positive probe: ringbuf is THE normal telemetry channel, so the
 * output-channel lever has a real FP cost.
 *
 * Classic-eBPF style; no vmlinux.h.
 * Build: clang -O2 -g -target bpf -c ringbuf_telemetry.bpf.c -o ringbuf_telemetry.bpf.o
 */
static unsigned long long (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, unsigned int size) = (void *)16;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, unsigned long long size,
                                    unsigned long long flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, unsigned long long flags) = (void *)132;

struct evt { unsigned int pid; char comm[16]; };

/* declared elsewhere by the loader; offset/layout elided (static fixture) */
extern char events_rb[];

__attribute__((section("tracepoint/syscalls/sys_enter_execve"), used))
int ringbuf_telemetry(void *ctx)
{
	struct evt *e = bpf_ringbuf_reserve(events_rb, sizeof(*e), 0);   /* 131 — reserve */
	if (!e)
		return 0;
	e->pid = bpf_get_current_pid_tgid() >> 32;                       /* 14  — own pid  */
	bpf_get_current_comm(e->comm, sizeof(e->comm));                 /* 16  — own comm */
	bpf_ringbuf_submit(e, 0);                                       /* 132 — publish  */
	return 0;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
