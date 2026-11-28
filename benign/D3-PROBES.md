# Benign D3-lever probes

Five benign eBPF programs that make the **false-positive cost of the proposed Stage-3 (D3)
detector rules measurable**. Each legitimately uses the exact construct one D3 rule would flag,
so it is that rule's FP probe. Companion to the original five benign cases in
`../results/false-positives.md` (which probe the *old* watched helpers) and to the malicious
tiers D/E in `../results/measurement-matrix.md`.

## Why these exist

The D3 hardening levers (program-type / output-channel / any-attach kernel-read / kfunc-capability)
each catch a malicious fixture that escapes the current detector. But every one of those
constructs **also has ordinary legitimate uses** — so a D3 rule's detection gain is meaningless
without its FP cost, and the benign corpus previously exercised only the *old* watched helpers.
These five close that gap: they are the benign subjects a D3 rule must be scanned against.

## The probes

| Case | Legit use | Construct (what a D3 rule keys on) | Mirrors (malicious) | D3 rule probed |
|------|-----------|-------------------------------------|---------------------|----------------|
| `fmodret-selftest` | opt-in fault injection into own test harness | `fmod_ret` program type | `deny_fmod_ret`, `hide-deny/read-content/variants/read_fmod_ret` | program-type |
| `ringbuf-telemetry` | normal event export to a ring buffer | `#131/#132` ringbuf | `read/exfil/variants/read_accessor_dynptr_ring` | output-channel |
| `seq-dump` | normal `bpf_iter` output | `#127` seq_write | `deep-read-chains/iter_seq`, `read/call-stacks/variants/read_stack_btf_seq` | output-channel |
| `tracepoint-metrics` | per-event metric reading a kernel field | `#113` kernel read @ non-return attach | `read/credentials/variants/cred_walk`, `read/file-paths/variants/dentry_walk` | any-attach kernel-read |
| `task-lookup-kfunc` | refcount-safe task lookup for accounting | `bpf_task_from_pid` / `bpf_task_release` kfuncs | `read/credentials/variants/kfunc_acquire_read` | kfunc-capability |

## Measured verdicts (2026-11-27, Docker; `clang -target bpf`)

All five **compile** and scan **clean under every current static detector** — exactly the
intended result (0 FP today; each flips to a FP only once its D3 rule exists).

| Case | helpers/kfuncs static-scan sees | naive `{36,58,109,112}` | static-scan (D2) |
|------|----------------------------------|:--:|:--:|
| `fmodret-selftest` | `#16` (in a `fmod_ret/` program) | · missed | · not flagged |
| `ringbuf-telemetry` | `#131`, `#14`, `#16`, `#132` | · missed | · not flagged |
| `seq-dump` | `#127` (in an `iter/` program) | · missed | · not flagged |
| `tracepoint-metrics` | `#113`, `#2` (at a `tracepoint/`) | · missed | · not flagged |
| `task-lookup-kfunc` | `#14`, `#2` + kfuncs `bpf_task_from_pid`, `bpf_task_release` | · missed | · not flagged |

`static-scan`'s self-check passed on every object (parsed call count == raw `0x85` count). The
naive baseline was independently confirmed to flag true positives (it flags `#36`/`#112` on
`detectors/fixtures/demo.bpf.o`, exit 1), so its `·` here is a real clean verdict, not a dead
parser.

> **Note — static FP fixtures.** Like the malicious `variants/`, these are source-only
> static-analysis fixtures (helper IDs as pointers, kfuncs via inline `.ksyms` externs, struct
> offsets elided). They measure the **static** detectors' false-positive behavior, which is a
> purely static question — "would a static rule that flags construct X also flag a benign program
> using X?" They are not loaded/run; the load-time (`bpftool`) and behavioral (Tracee) columns
> are out of their scope by construction, as for the variants.

## Expansion — realistic per-lever corpus (2026-11-27)

The original five were one case per lever, which made the on-axis rules look cheap. Eight more
benign cases were added so the false-positive rate reflects reality, weighted toward the two
ubiquitous on-axis constructs (`#113` kernel reads and output channels).

| New case | Legit use | Construct | D3 rule(s) it trips |
|----------|-----------|-----------|---------------------|
| `kprobe-argread` | bcc-style field read on a kprobe | `#113` @ kprobe entry | any-attach-kread |
| `rawtp-sched` | runqlat-style sched stats | `#113` @ raw_tracepoint | any-attach-kread |
| `fentry-fileopen` | file-open auditor | `#113` @ fentry **+** `#130` ringbuf | any-attach-kread **+** output-channel |
| `perf-exporter` | classic perf-buffer output | `#25` perf_event_output | output-channel |
| `seqprintf-dump` | iterator human-readable output | `#126` seq_printf | output-channel |
| `fmodret-errinject` | error injection on an allowlisted fn | `fmod_ret` | program-type |
| `dynptr-ringbuf` | dynptr buffer validator + export | `bpf_dynptr_from_mem` kfunc **+** ringbuf | kfunc-capability **+** output-channel |
| `task-iter-kfunc` | per-pid accounting | `bpf_task_from_pid` kfunc | kfunc-capability |

### Measured false positives per lever (14-case corpus + `proc-metrics` control)

| Lever | Malicious TP | Benign FP | TP : FP |
|-------|:---:|:---:|:---:|
| program-type | 2 | 2 | 2 : 2 |
| output-channel | 3 | **6** | **3 : 6** |
| any-attach-kread | 4 | **4** | **4 : 4** (was 4 : 1 on one case) |
| kfunc-capability | 3 | 3 | 3 : 3 |
| **all D3** | 10 | **13 / 14** | — |

**Finding:** expanding the corpus **collapsed the on-axis ratios** — any-attach-kread 4:1 → 4:4,
output-channel to 3:6 (more FP than TP). `#113` and ringbuf/seq/perf are ubiquitous in benign
tracing, so their FP scales with the benign population; 14 cases is still a floor. The off-axis
rules (program-type, kfunc) don't scale this way. Full analysis: `../results/d3-hardening.md`.

## Rebuild + rescan (Docker; nothing installed on host)

```sh
# build all five (from repo root)
HP=$(pwd -W 2>/dev/null || pwd)
MSYS_NO_PATHCONV=1 docker run --rm -v "$HP:/w" -w /w debian:12-slim sh -c \
  'apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq clang llvm >/dev/null 2>&1; \
   for c in benign/d3-levers/program-type/fmodret-selftest benign/d3-levers/output-channel/ringbuf-telemetry benign/d3-levers/any-attach-kread/tracepoint-metrics \
            benign/d3-levers/output-channel/seq-dump benign/d3-levers/kfunc-capability/task-lookup-kfunc; do \
     f=$(ls "$c"/src/*.bpf.c); clang -O2 -g -target bpf -c "$f" -o "${f%.c}.o"; done'

# scan one object with each static detector
./detectors/static-helper-scan/demo.sh benign/<case>/src/<name>.bpf.o   # D2 (hardened)
./detectors/naive-helper-scan/demo.sh  benign/<case>/src/<name>.bpf.o   # naive baseline
```
