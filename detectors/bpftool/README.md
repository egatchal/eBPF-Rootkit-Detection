# detector: bpftool (second static/helper-based opinion)

**What it is:** the official upstream BPF inspection CLI. `bpftool prog dump xlated`
disassembles a loaded program and shows each helper `call` by id/name; `bpftool prog show`
and `map show` inventory what is loaded in the kernel.

**Detection class:** live/static, **helper-visible** — the same category as
`ebpfkit-monitor`'s static mode, so it is an apples-to-apples *second* data point on "does
a helper-based method surface the flagged helper?" The difference: ebpfkit-monitor parses
the ELF `.o` on disk (no kernel); bpftool dumps a program **after it is loaded** into the
kernel, so it needs the WSL2 kernel path.

**Why it is in our matrix:**
1. Confirms the flagged helper is visible to a second, trusted, official tool.
2. Has a documented **blind spot** worth demonstrating: a rootkit using
   `bpf_override_return` can hide its own programs from `bpftool prog show` *enumeration*
   (fetching by explicit id with `bpftool prog show id N` can expose the gap). See
   Datadog's "detection primitives for eBPF rootkits."

## Easy demo (one command)

Requires Docker running (Docker Desktop on Windows shares the WSL2 kernel 6.6, which is
eBPF-capable). From this directory:

```sh
./demo.sh                 # loads the write-user benign sample, dumps its helper calls
./demo.sh ../../benign/read-user-trace/src/read_user_trace.bpf.o
./demo.sh <path-to.o>     # any compiled eBPF object
```

The script builds the image on first use, loads the object into the kernel inside a
privileged container, and prints `prog show` + `prog dump xlated`. The helper names in the
xlated dump are the same ones `ebpfkit-monitor report` prints statically.

> **Status:** **run end-to-end** on 2026-11-22 (Docker Desktop + WSL2 kernel
> `6.6.87.2-microsoft-standard-WSL2`), driven from Git-Bash via the path-robust demo.

### Results — benign suite (bpftool)

| Case | Flagged helper | bpftool outcome |
|------|----------------|-----------------|
| `write-user-test` | `bpf_probe_write_user` | **LOADED** — `call bpf_probe_write_user` + `bpf_get_current_comm` visible in xlated dump |
| `read-user-trace` | `bpf_probe_read_user[_str]` | **LOADED** — `call bpf_probe_read_user_str` + `bpf_probe_read_user` visible |
| `proc-metrics` | `bpf_get_current_comm` | **LOADED** — `call bpf_get_current_pid_tgid` + `bpf_get_current_comm` visible |
| `error-injection` | `bpf_override_return` | **LOAD FAILED** — `unknown func bpf_override_return#58`: this kernel lacks `CONFIG_BPF_KPROBE_OVERRIDE`, so the verifier rejects it |
| `self-watchdog` | `bpf_send_signal` | **LOAD FAILED** — libbpf can't guess a program type for section `perf_event/watchdog_tick` (section-name/tooling issue, not a helper or verifier one) |

**Finding.** For the three that load, bpftool surfaces the flagged helper by name —
confirming a second, official helper-based tool keys on the same `call`s as
`ebpfkit-monitor`. But bpftool has a blind spot the pure-ELF static scan does **not**:
it can only inspect a program **after it loads**, so the two cases that fail to load on
this kernel are invisible to it, while `ebpfkit-monitor` flagged both from the `.o`
alone. Load-dependent inspection is strictly weaker than on-disk ELF parsing for an
analyst whose kernel differs from the target's.

## Caveats

- **Needs a loaded program**, so it needs a live eBPF-capable kernel (WSL2). Unlike the
  static ELF scan, it is not a pure file parse.
- Some helpers only *load* under certain kernel configs: `bpf_override_return` needs
  `CONFIG_FUNCTION_ERROR_INJECTION`/`CONFIG_BPF_KPROBE_OVERRIDE`. Samples using
  `bpf_probe_read_user` / `bpf_probe_write_user` load without that. The demo reports a load
  failure explicitly (itself a data point) rather than hiding it.
- This is **not** a behavioral detector — it shows what a program *contains/loaded as*, not
  what it does at runtime. For that contrast see `../tracee/`.
