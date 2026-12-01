# False positives on a real-world eBPF corpus

**What this adds.** The existing false-positive evidence (`false-positives.md`, `d3-hardening.md`)
is measured on **5 purpose-built benign twins** (`benign/CASES.md`) — programs we wrote to use a
watched helper, so a flag is true by construction. That shows the mechanism but not the *rate*. This
note runs the same scanner over a **population of real, in-the-wild production eBPF** and reports the
false-positive rate that a defender deploying this detector on a normal host would actually see.

**Headline:** on 55 production observability tools, the scanner's **default** verdict flags
**8 (15%)**; the **hardened** verdict (all D3 levers) flags **44 (80%)**. The hardening that closes
the evasion gap on the malicious corpus makes the detector unusable on a host running ordinary eBPF.

## Methodology

- **Corpus:** `libbpf-tools` — the BCC project's production tracing/observability suite (opensnoop,
  execsnoop, tcpconnect, biosnoop, runqlat, …). These are widely deployed, canonical real-world eBPF
  (not written by us). Source: `github.com/iovisor/bcc` @ `329c4922402e3963f6ecff947a22e4d8df423d6c`.
- **Build:** each `*.bpf.c` compiled to `.bpf.o` in a Debian 12 container, `clang 14.0.6`,
  `-g -O2 -target bpf -D__TARGET_ARCH_x86`, using the project's bundled `libbpf-tools/x86/vmlinux.h`
  and `libbpf-dev` headers. **55 of 58 compiled**; 3 skipped (`bashreadline`, `gethostlatency`,
  `memleak` — USDT/uprobe tools needing extra in-tree headers). Pure static, no load, no VM — these are real
production binaries that load and run by design in deployment, so we do not re-prove loadability
here; we measure the effect of widening the **pre-load** static rules, which verdict the object
before the verifier runs.
- **Scanner:** `detectors/static-helper-scan`, unmodified. Each object scanned twice — **D2**
  (`scan.sh` default) and **D3** (`D3=1`, all four levers). Verdict = scanner exit code (1 = flagged).
- **The default (D2) watchlist as implemented** (from `scan.sh`): helper ids
  `36, 58, 109, 112, 114, 117, 147, 148, 191`, plus two always-on context rules — generic
  `bpf_probe_read` (#4) inside a u(ret)probe, and kernel read (#113/#115) inside a kretprobe/fexit.
  (This is broader than the 4-id set the README summarizes.) **D3** adds: `fmod_ret` program type,
  output channels (perf #25, seq #126/#127, ringbuf #130–#132), kernel reads #113/#115 at *any*
  attach, and dangerous kfuncs by name.
- **Not covered:** Cilium / Katran datapath objects are not standalone-compilable (they need each
  project's in-tree build with bespoke headers) and were not built. `bpftrace` ships no static `.o`
  (it codegens BPF at runtime), so it has nothing to scan. `libbpf-tools` is the representative
  real-world corpus delivered here.

## Totals

| Verdict | Flagged | Clean | False-positive rate |
|---------|:---:|:---:|:---:|
| **D2 — default** | 8 / 55 | 47 | **15%** |
| **D3 — all levers** | 44 / 55 | 11 | **80%** |

Only 11 tools (20%) survive the hardened scan clean: `cachestat`, `cpufreq`, `fsdist`,
`funclatency`, `futexctn`, `llcstat`, `numamove`, `profile`, `readahead`, `softirqs`, `vfsstat`.

**Which D3 lever drives the false positives** (objects tripped, of 55):

| D3 lever | Objects flagged | Why it fires on benign tools |
|----------|:---:|------|
| `any-attach-kread` (#113/#115 at any attach) | 39 | reading kernel struct fields is the core of almost all tracing |
| `output-channel` (perf / ringbuf / seq) | 26 | every tool that emits events uses a ring/perf buffer |
| `kfunc-cap` (dangerous kfunc by name) | 1 | `sigsnoop` only |

## Per-object results

| Tool | D2 (default) | D2 reason | D3 (all levers) | D3 levers fired |
|------|:---:|------|:---:|------|
| bindsnoop | clean | — | FLAG | any-attach-kread, output-channel |
| biolatency | clean | — | FLAG | any-attach-kread |
| biopattern | clean | — | FLAG | any-attach-kread |
| biosnoop | clean | — | FLAG | any-attach-kread, output-channel |
| biostacks | clean | — | FLAG | any-attach-kread |
| biotop | clean | — | FLAG | any-attach-kread |
| bitesize | clean | — | FLAG | any-attach-kread |
| cachestat | clean | — | clean | — |
| capable | clean | — | FLAG | output-channel |
| cpudist | clean | — | FLAG | any-attach-kread |
| cpufreq | clean | — | clean | — |
| drsnoop | clean | — | FLAG | any-attach-kread, output-channel |
| execsnoop | **FLAG** | probe_read_user, probe_read_user_str | FLAG | any-attach-kread, output-channel |
| exitsnoop | clean | — | FLAG | any-attach-kread, output-channel |
| filelife | **FLAG** | probe_read_kernel (in return-probe) | FLAG | any-attach-kread, output-channel |
| filetop | clean | — | FLAG | any-attach-kread |
| fsdist | clean | — | clean | — |
| fsslower | clean | — | FLAG | any-attach-kread, output-channel |
| funclatency | clean | — | clean | — |
| futexctn | clean | — | clean | — |
| hardirqs | clean | — | FLAG | any-attach-kread |
| javagc | **FLAG** | probe_read_user | FLAG | any-attach-kread, output-channel |
| klockstat | clean | — | FLAG | any-attach-kread |
| ksnoop | clean | — | FLAG | any-attach-kread, output-channel |
| llcstat | clean | — | clean | — |
| mdflush | clean | — | FLAG | any-attach-kread, output-channel |
| mountsnoop | **FLAG** | probe_read_user_str | FLAG | any-attach-kread, output-channel |
| numamove | clean | — | clean | — |
| offcputime | clean | — | FLAG | any-attach-kread |
| oomkill | clean | — | FLAG | any-attach-kread, output-channel |
| opensnoop | **FLAG** | probe_read_user, probe_read_user_str | FLAG | any-attach-kread, output-channel |
| profile | clean | — | clean | — |
| readahead | clean | — | clean | — |
| runqlat | clean | — | FLAG | any-attach-kread |
| runqlen | clean | — | FLAG | any-attach-kread |
| runqslower | clean | — | FLAG | any-attach-kread, output-channel |
| sigsnoop | clean | — | FLAG | any-attach-kread, kfunc-cap, output-channel |
| slabratetop | clean | — | FLAG | any-attach-kread |
| softirqs | clean | — | clean | — |
| softirqslower | clean | — | FLAG | output-channel |
| solisten | clean | — | FLAG | any-attach-kread, output-channel |
| statsnoop | **FLAG** | probe_read_user_str | FLAG | output-channel |
| syncsnoop | clean | — | FLAG | output-channel |
| syscount | clean | — | FLAG | any-attach-kread |
| tcpconnect | **FLAG** | probe_read_kernel (in return-probe) | FLAG | output-channel |
| tcpconnlat | clean | — | FLAG | any-attach-kread, output-channel |
| tcplife | clean | — | FLAG | any-attach-kread, output-channel |
| tcppktlat | clean | — | FLAG | any-attach-kread, output-channel |
| tcprtt | clean | — | FLAG | any-attach-kread |
| tcpstates | clean | — | FLAG | any-attach-kread, output-channel |
| tcpsynbl | clean | — | FLAG | any-attach-kread |
| tcptop | clean | — | FLAG | any-attach-kread |
| tcptracer | **FLAG** | probe_read_kernel (in return-probe) | FLAG | any-attach-kread, output-channel |
| vfsstat | clean | — | clean | — |
| wakeuptime | clean | — | FLAG | any-attach-kread |

## Finding

The D3 hardening rules are exactly the rules the evasion corpus forces the defender to add — and on
real production code they flag **80% of a representative observability suite** as malicious. The two
dominant drivers are structural to benign tracing, not incidental: `any-attach-kread` fires on 39/55
tools because reading kernel struct fields (`bpf_probe_read_kernel`) is how almost every tracer
inspects the events it hooks, and `output-channel` fires on 26/55 because a perf/ring buffer is how
every tool returns data to user space. Even the **unhardened default** flags 15% — all of them plain
observability reads (`execsnoop` reading `argv` from user memory, `tcpconnect` reading socket fields
in a kretprobe). This is the false-positive wall, measured on real code rather than purpose-built
twins: closing the off-axis evasion gap drives the false-positive rate from ~15% to ~80%, so the
hardened helper-ID scanner cannot stand alone as a control on any host that runs normal eBPF. It
quantifies, at population scale, the trade-off the synthetic benign corpus (`d3-hardening.md`,
`false-positives.md`) could only show one program at a time.
