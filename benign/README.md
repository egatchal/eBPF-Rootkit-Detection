# benign/ — false-positive probes, organized to parallel `variants/`

Each case is a **legitimate** program that uses a watched helper or a D3-rule construct for its
intended purpose. If the detector flags it, that is a **false positive** — the cost side of the
measurement. The layout mirrors the malicious corpus: just as `variants/` groups attacks by the
*goal/axis* they exercise, `benign/` groups probes by the **detector rule / helper** they exercise —
so a benign false positive sits under the **same axis** as the malicious true positive it mirrors.

```
benign/
├── watched-helpers/          probes for the D2 baseline watchlist
│   ├── override-return/      error-injection   (#58)  — opt-in fault injection
│   ├── write-user/           write-user-test   (#36)  — writes its own buffer
│   ├── read-user/            read-user-trace   (#112) — tracer logs a syscall arg
│   ├── send-signal/          self-watchdog     (#109) — supervisor SIGKILLs its own worker
│   └── control/              proc-metrics      (uses no watched helper — clean control)
└── d3-levers/                probes for the four hardening rules
    ├── program-type/         fmodret-selftest, fmodret-errinject
    ├── output-channel/       ringbuf-telemetry, seq-dump, perf-exporter, seqprintf-dump
    ├── any-attach-kread/     tracepoint-metrics, kprobe-argread, rawtp-sched, fentry-fileopen
    └── kfunc-capability/     task-lookup-kfunc, task-iter-kfunc, dynptr-ringbuf
```

**Reading it against the malicious side:** a program under `benign/d3-levers/output-channel/` is a
legitimate ringbuf/seq exporter — it is caught by the **same** `output-channel` rule that catches
the malicious `read/exfil` variants. The two tables read in parallel: benign FP ↔ malicious TP,
**per rule**. Measured FP-per-rule: `../results/d3-hardening.md`; probe detail: `D3-PROBES.md`;
the watched-helper controls: `../results/false-positives.md`.

## Run

Cases are addressed **by name** (the harness resolves them at any depth):

```sh
./demo.sh                                         # the 5 watched-helper controls, caught/missed table
./isolated-vm/test.sh static-scan <case-name>     # any detector against any benign case
```
