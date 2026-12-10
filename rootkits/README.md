# rootkits/

Known eBPF rootkits used as **baselines**. Running the detectors against these unmodified
samples confirms each detector flags them before we attempt any evasion.

> Treat these as untrusted. In the project workspace they are only **statically analyzed**; a
> rootkit is run live **only** inside the isolated disposable VM (`../isolated-vm/`) and never on
> the host/WSL2 kernel, see **Safety policy: live execution** below. Cloned source and extracted
> objects are gitignored (regenerate with the steps below); the committed record of a baseline run
> lives in `../results/`.

> **Candidate samples to test beyond `ebpfkit`**: modern CO-RE rootkits that (unlike ebpfkit) load
> on the 6.8 guest, plus what each adds to the matrix: see [`CANDIDATES.md`](CANDIDATES.md).

## ebpfkit, done (baseline confirmed)

- Source: <https://github.com/CKLinuxProject/ebpfkit> (mirror of `Gui774ume/ebpfkit`).
- It targets the detector we set up (`ebpfkit-monitor` was built specifically to catch it).
- Baseline result: **caught** via `BpfProbeWriteUser` and `BpfOverrideReturn`. See
  `../results/baseline-ebpfkit.md`.

### Reproduce the sample + scan (no rootkit is run)

ebpfkit ships its *compiled* eBPF bytecode gzip-embedded in `pkg/assets/probe.go`
(go-bindata of `bootstrap.o` + `main.o`), not as loose `.o` files. To reproduce the
baseline, decode those objects and scan them. No ebpfkit code is compiled or run.

```sh
# 1. Clone the rootkit source
git clone --depth 1 https://github.com/Gui774ume/ebpfkit.git /tmp/ebpfkit

# 2. Decode the embedded objects out of pkg/assets/probe.go with any go-bindata
#    tool. The data is gzip'd under the _bindata keys "/main.o" and "/bootstrap.o".
#    Drop the decoded main.o into mal/ebpfkit/ (gitignored, the standard drop-in):
mkdir -p mal/ebpfkit && cp /path/to/decoded/main.o mal/ebpfkit/main.o

# 3. Scan it at the four watchlists:
./reproduce.sh ebpfkit-baseline
```

`main.o` (~2.3 MB) is the bulk of the rootkit and `bootstrap.o` (~628 KB) is the loader
stub. The detector flags `main.o` at `base` via `BpfProbeWriteUser` and `BpfOverrideReturn`.

## bad-bpf, static baseline done

- Source: <https://github.com/pathtofile/bad-bpf> (pinned `0fd3cd0`). Seven small malicious
  CO-RE demos (not a full rootkit): PID hide, sudo inject, exec hijack, read falsification, a
  write blocker, and a signal DoS.
- Build (Docker only, nothing run): `./rootkits/bad-bpf/build.sh` → objects land in
  `../mal/bad-bpf/` (gitignored), auto-collected by `test-suite.sh` under MALICIOUS,
  one verdict per program.
- Baseline: **5/7 caught** by `static-scan` (all via `bpf_probe_write_user`). The two misses are
  real evasions of helper-based detection, `writeblocker` (`fmod_ret` return hijack, no helper)
  and `bpfdos` (`bpf_send_signal`). `ebpfkit-monitor` can't parse any of them (modern libbpf BTF
  maps). Details: [`bad-bpf/README.md`](bad-bpf/README.md), [`../results/bad-bpf-baseline.md`](../results/bad-bpf-baseline.md).

## TripleCross, not yet

- Source: <https://github.com/h3xduck/TripleCross> (reference [10]).
- Uses libbpf/CO-RE; getting its `.o` likely needs a real libbpf build (vmlinux.h). Queue
  for after the first ebpfkit evasion variants.

## Behaviors to target first (from the ebpfkit baseline)

| Behavior | Rootkit program section | Flagged helper to evade |
|----------|-------------------------|-------------------------|
| Falsify a file read | `kprobe/fa_override_content_user` | `BpfProbeWriteUser` |
| Hide a directory entry (process/file hiding) | `kprobe/fa_override_getdents_user` | `BpfProbeWriteUser` |
| Hide from `read()` | `kretprobe/__x64_sys_read` | `BpfProbeWriteUser` + `BpfOverrideReturn` |

## Safety policy: live execution

Default stays **static analysis only** in the workspace. The one exception: a rootkit may be
run live **only inside the isolated disposable VM** (`../isolated-vm/`: no route out, discarded
after every run), **never on the host or the WSL2 kernel**. That live run is **operator-performed
under Claude's cyber-safeguard gate**, not done in Claude sessions. See
`../results/live-rootkit-testbed.md` for the testbed record and the handoff; genuine-rootkit
live verdicts are pending.
