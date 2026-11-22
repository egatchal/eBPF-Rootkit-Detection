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

> **Status:** scripted but **not yet run end-to-end** — the Docker daemon was stopped when
> this stub was authored, and Tracee's BTF requirement on this WSL2 kernel is unverified.
> Run `./demo.sh` with Docker up; if it warns about missing BTF, fetch a BTFHUB blob for
> `6.6.87.2-microsoft-standard-WSL2` (or test under a distro kernel that ships BTF) and
> record the outcome here.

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
