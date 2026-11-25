# isolated-vm

Docker-only harness that boots a **disposable** Ubuntu 24.04 guest (kernel 6.8,
stock cloud image) under QEMU/KVM, runs an injected script as root, captures the
output, and discards the guest. The harness and detector plumbing are benign
infrastructure; **no rootkit code is in this directory**.

Record of results: [`../results/live-rootkit-testbed.md`](../results/live-rootkit-testbed.md).

## Modes

```
./isolated-vm/demo.sh --smoke                  # boot + kernel/BTF/bpftool/isolation checks -> SMOKE_OK
./isolated-vm/demo.sh --bpftool [--obj <.o>]   # two-axis bpftool detector -> bpftool-verdict.txt
./isolated-vm/demo.sh --tracee  [--obj <.o>]   # behavioral Tracee detector -> tracee-verdict.txt
./isolated-vm/demo.sh --all                    # smoke -> bpftool -> tracee on the benign object,
                                               # then regenerates the benign section of
                                               # results/live-rootkit-testbed.md
./isolated-vm/run-vm.sh <script> <out-dir>     # reusable: run any script in a fresh guest
```

Each detector run boots its own fresh guest (so one detector's state cannot pollute the other).
Default object is the benign `benign/write-user-test`; verdicts land in
`.cache/{bpftool,tracee}-out/out/`.

- **bpftool verdict:** `ENUMERABLE` (is the program listed by `prog show`) plus per-helper
  `visible|absent` from `prog dump xlated`. Fails loudly if bpftool itself errors.
- **Tracee verdict:** `SIGNATURE_TRIPPED yes|no`, `POSITIVE_CONTROL` (a module load that must trip
  `kernel_module_loading`, proving the detector can fire), `BASELINE_NOISE` (signatures firing on
  the stock kernel at rest, subtracted). Fails loudly if Tracee is unarmed or crashes.

## Harness details

- Isolation: `-nic user,restrict=on` (guest has no route out). `-nic none` hangs cloud-init.
- Disposable: qcow2 overlay on the cached base image (`.cache/base.img`), deleted on exit.
- Script injected via a cloud-init NoCloud seed ISO (Tracee and the object via a data ISO);
  output read from the serial console between markers. Files the script writes to `/var/tmp/out`
  come back in `<out-dir>/out/`.
- `run-vm.sh` exits with the script's exit code. Outputs: `guest.log`, `console.log`.
- Requires Docker with `--device /dev/kvm`. Works from Git-Bash/WSL/Linux.

## The `--obj` drop-in and the gated genuine-rootkit run

`--bpftool --obj <path>` and `--tracee --obj <path>` run the same detectors on any compiled eBPF
object. That is the hook for the genuine-ebpfkit data point.

**This run is gated and operator-performed.** Claude's real-time cyber safeguards stopped a spike
that patched genuine ebpfkit to load and perform its hiding/falsification, and the safeguard covers
the whole session, so building it as a runnable payload and making it load and trigger (plan Tasks
2 and 3) were deliberately not done here. They are for the operator in an authorized lab (or Claude
under Anthropic's Defense Access / Cyber Verification path). No genuine-rootkit verdicts exist yet.

Operator notes, from the spikes:

- Run the rootkit **only inside this disposable guest**, never on the host or the WSL2 kernel.
- Genuine ebpfkit builds with zero patches (`golang:1.21`), but its 2021 pre-CO-RE bytecode does
  not load on modern kernels: its XDP network-C2 programs exceed the 6.8 verifier budget (and fail
  a different bounds check on 5.15), and its all-or-nothing loader then blocks everything. The
  chosen path is to exclude the XDP C2 and run the kprobe hide/falsify programs.
- **Known limitation: Tracee baseline subtraction matches by signature NAME only.** `ftrace_hook`
  and `hooked_seq_ops` fire on the stock kernel at rest, so a rootkit tripping only those would be
  masked. Refine matching to name plus symbol/arg before trusting a `SIGNATURE_TRIPPED: no`.
- The bpftool path ships the object base64 inside cloud-init user-data, which has a size limit; the
  genuine `main.o` is ~2.3 MB, so it will likely need the data-ISO route (as the Tracee path uses) rather than user-data.
- Tracee readiness relies on the pinned v0.23.2 `-l debug` output.

Status: Tasks 1, 4, 5, 6 done (benign-validated); Tasks 2-3 (genuine rootkit) gated/pending.
