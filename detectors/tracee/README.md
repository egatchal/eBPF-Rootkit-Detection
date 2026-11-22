# detector: Tracee (runtime / behavioral contrast)

**What it is:** Aqua Security's open-source eBPF runtime security tool. Instead of
inventorying helpers, it **correlates eBPF-load events with the perf events (tracepoints /
kprobes) a program attaches to** and ships signatures that flag suspicious eBPF activity
(e.g. it catches `pamspy`). It observes the system as programs run.

**Detection class:** **runtime / behavioral** — a *different* class from `ebpfkit-monitor`
and `bpftool`. This is the important contrast for our thesis: our evasion targets **static,
helper-based** detection and does **not** claim to beat behavioral detectors. Tracee marks
the boundary — a variant that evades the static helper scan may still be caught here,
because Tracee keys on *what the program does and where it attaches*, not which helper id
appears in a `call`.

**Why it is in our matrix:** gives a credible behavioral column, and lets us state
honestly where static-helper evasion stops working.

## Easy demo

Requires Docker running. Tracee needs a privileged container and kernel **BTF** (CO-RE);
WSL2 6.6 may not expose `/sys/kernel/btf/vmlinux`, in which case Tracee needs a BTFHUB blob
for the kernel. The demo script checks for BTF and warns.

```sh
./demo.sh                 # run Tracee ~25s, print any eBPF/bpf events it observes
./demo.sh --load ../../benign/write-user-test/src/self_write_test.bpf.o
                          # also load that object mid-capture so Tracee sees the load event
```

The `--load` form reuses the `bpftool` detector image to load a sample into the kernel
while Tracee is watching, so you can see the behavioral detector register the eBPF program
load in real time.

> **Status:** **run end-to-end** on 2026-11-22. BTF requirement **resolved**: this WSL2
> kernel (`6.6.87.2-microsoft-standard-WSL2`) **does** expose `/sys/kernel/btf/vmlinux`,
> so no BTFHUB blob is needed. Two script fixes were required to get a capture:
> (1) Tracee needs `-v /etc/os-release:/etc/os-release-host:ro` or it prints a
> `LIBBPFGO_OSRELEASE` error and exits immediately (the cause of the first empty run);
> (2) the sample must be loaded only **after** Tracee arms its probes — the demo now
> waits for the `started tracee` log line instead of a fixed `sleep 5`.

### Results — benign suite (Tracee)

Loading `write-user-test` (`bpf_probe_write_user`) mid-capture: Tracee's `security_bpf`
event fired **~80 times** and the benign program load was among them.

**Finding — the nuance that matters.** `security_bpf` is a raw LSM hook on *every*
`bpf()` syscall; it fires for a benign load exactly as it would for a rootkit's, so at
the **event** level a behavioral tool is no better at telling intent apart than the
helper scanners — it simply sees "a bpf program loaded." The actual discrimination lives
in Tracee's named **signatures** (e.g. its `pamspy`/anti-debug detections), which
correlate attach points and behavior. **None of our benign cases trip a Tracee
signature** — the honest behavioral result is *not flagged*, in contrast to the static
helper scanners that flag all five. This is the boundary our thesis names: static-helper
evasion is about the helper scanners; the behavioral column is where it stops being the
right question.

## Caveats

- Heavier than the static detectors: large image, privileged, needs a live kernel + BTF.
- Behavioral detection means the program must actually **run/attach** to produce the most
  interesting signal — not just be parsed. The benign cases here are static fixtures; to
  exercise Tracee fully they need real loaders/attach points.
- A benign case that Tracee *doesn't* flag, while ebpfkit-monitor does, is a meaningful
  result (fewer false positives from a behavioral approach) — record both per case.

## Reference

- Aqua: "Detecting eBPF Malware with Tracee" —
  <https://www.aquasec.com/blog/detecting-ebpf-malware-with-tracee/>
