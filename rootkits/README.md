# rootkits/

Known eBPF rootkits used as **baselines**. Running the detectors against these unmodified
samples confirms each detector flags them before we attempt any evasion.

> Treat these as untrusted. In the project workspace they are only **statically analyzed**; a
> rootkit is run live **only** inside the isolated disposable VM (`../isolated-vm/`) and never on
> the host/WSL2 kernel — see **Safety policy: live execution** below. Cloned source and extracted
> objects are gitignored (regenerate with the steps below); the committed record of a baseline run
> lives in `../results/`.

> **Candidate samples to test beyond `ebpfkit`** — modern CO-RE rootkits that (unlike ebpfkit) load
> on the 6.8 guest, plus what each adds to the matrix: see [`CANDIDATES.md`](CANDIDATES.md).

## ebpfkit — done (baseline confirmed)

- Source: <https://github.com/CKLinuxProject/ebpfkit> (mirror of `Gui774ume/ebpfkit`).
- It targets the detector we set up (`ebpfkit-monitor` was built specifically to catch it).
- Baseline result: **caught** via `BpfProbeWriteUser` and `BpfOverrideReturn`. See
  `../results/baseline-ebpfkit.md`.

### Reproduce the sample + scan (no rootkit is run)

ebpfkit ships its *compiled* eBPF bytecode gzip-embedded in `pkg/assets/probe.go`
(go-bindata of `bootstrap.o` + `main.o`). We extract those objects by decompressing that
data in an **isolated** Go module, so none of the rootkit's own code is compiled or run.

```sh
# 1. Clone the rootkit source (into this directory)
git clone --depth 1 https://github.com/Gui774ume/ebpfkit.git rootkits/ebpfkit

# 2. Extract the embedded eBPF objects into rootkits/ebpfkit/extracted/
#    (uses the isolated extractor module kept under tools/extract-assets/)
#    See tools/extract-assets/README.md for the one-liner; it copies the repo's
#    pkg/assets/probe.go into a throwaway `package main` and calls Asset("/main.o").

# 3. Scan with the detector (image built per ../detectors/ENVIRONMENT.md)
docker run --rm -v "$PWD/rootkits/ebpfkit/extracted:/samples:ro" \
  ebpfkit-monitor report --asset /samples/main.o
docker run --rm -v "$PWD/rootkits/ebpfkit/extracted:/samples:ro" \
  ebpfkit-monitor prog   --asset /samples/main.o --helper BpfProbeWriteUser
```

The two objects we get: `main.o` (~2.3 MB, the bulk of the rootkit) and
`bootstrap.o` (~628 KB, the loader stub).

## bad-bpf — static baseline done

- Source: <https://github.com/pathtofile/bad-bpf> (pinned `0fd3cd0`). Seven small malicious
  CO-RE demos (not a full rootkit): PID hide, sudo inject, exec hijack, read falsification, a
  write blocker, and a signal DoS.
- Build (Docker only, nothing run): `./rootkits/bad-bpf/build.sh` → objects land in
  `../mal/bad-bpf/` (gitignored), auto-collected by `test-suite.sh` under MALICIOUS,
  one verdict per program.
- Baseline: **5/7 caught** by `static-scan` (all via `bpf_probe_write_user`). The two misses are
  real evasions of helper-based detection — `writeblocker` (`fmod_ret` return hijack, no helper)
  and `bpfdos` (`bpf_send_signal`). `ebpfkit-monitor` can't parse any of them (modern libbpf BTF
  maps). Details: [`bad-bpf/README.md`](bad-bpf/README.md), [`../results/bad-bpf-baseline.md`](../results/bad-bpf-baseline.md).

## TripleCross — not yet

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
