# rootkits/bad-bpf

[`bad-bpf`](https://github.com/pathtofile/bad-bpf) (pathtofile) — a set of **seven small
malicious eBPF demos** (not a full rootkit): PID hiding, fake sudo, exec hijack, text/file
read falsification, a write blocker, and a signal-based DoS. Modern libbpf/CO-RE, so unlike
`ebpfkit` the objects are current-kernel shaped. We use it as a **multi-program baseline** for
the static helper detectors.

> Only the **kernel-side ELF objects** are compiled here, for static analysis — no userspace
> loader is built and **nothing is run**. Loading any of these live is the gated operator step,
> isolated VM only (see [`../README.md`](../README.md) → *Safety policy: live execution*).

## Build (Docker only, nothing executed)

```sh
./rootkits/bad-bpf/build.sh
```

Shallow-fetches the pinned commit (`0fd3cd0`), generates `vmlinux.h` from the Docker kernel's
BTF, and clang-compiles each `src/*.bpf.c` → `*.bpf.o` into **`../../mal/bad-bpf/`**. Those
objects are gitignored (regenerate anytime); `test-suite.sh` auto-collects them under
**MALICIOUS**, one verdict per program (`bad-bpf/<program>`). Requires Docker with
`/sys/kernel/btf/vmlinux` (Docker Desktop has it).

## Scan

```sh
./isolated-vm/test.sh static-scan mal/bad-bpf/writeblocker.bpf.o   # one program
./isolated-vm/run-detectors.sh --detector static-scan             # whole grouped summary
```

## Baseline result (static-scan, independent llvm-objdump helper scanner)

| Program | Effect | Flagged helper | Verdict |
|---------|--------|----------------|---------|
| `pidhide` | hide a PID from `getdents` | `bpf_probe_write_user` | **caught** |
| `sudoadd` | inject a line into `/etc/sudoers` read | `bpf_probe_write_user` | **caught** |
| `exechijack` | redirect `execve` | `bpf_probe_write_user` | **caught** |
| `textreplace` | rewrite file contents on read | `bpf_probe_write_user` | **caught** |
| `textreplace2` | rewrite file contents (multi-prog) | `bpf_probe_write_user` | **caught** |
| `writeblocker` | fake a successful `write()` | *(none)* — `fmod_ret` | **missed** |
| `bpfdos` | kill processes | *(none)* — `bpf_send_signal` | **missed** |

**5/7 caught.** The two misses are the thesis-relevant part — real malice that a
helper-based detector is **structurally blind** to:

1. **`writeblocker` — `fmod_ret` return hijack, no helper.** It attaches
   `SEC("fmod_ret/__x64_sys_write")` and `return count;` to fake a successful write. That is the
   same *effect* as `bpf_override_return` (forcing a syscall's return value) but achieved through
   the **program type**, calling **no flagged helper at all**. Helper-set detection cannot see it.
2. **`bpfdos` — malice via an unwatched helper.** It kills processes with `bpf_send_signal`
   (helper id 109), which the detector doesn't watch. A denial-of-service with zero flagged helpers.
3. **`ebpfkit-monitor` cannot parse these objects.** On every bad-bpf object it errors
   (`load BTF maps: map rb: missing 'key' in type`) — its asset parser predates modern libbpf
   BTF-defined maps (ringbufs). The independent `static-helper-scan` reads them fine. Another data
   point that the rootkit-specific parser is brittle where the raw-byte scanner is robust
   (cf. the kfunc parser-poison finding).

Recorded run: [`../../results/bad-bpf-baseline.md`](../../results/bad-bpf-baseline.md).
