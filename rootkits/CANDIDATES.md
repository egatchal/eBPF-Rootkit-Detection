# Candidate malicious eBPF programs to test

Samples we could run through the testbed, beyond the `ebpfkit` baseline. Organized by what
matters here: **does it load on a modern kernel** (the 6.8 guest — so the VM detectors
`bpftool`/`tracee`/`loadtime` can see it live, a bar `ebpfkit`'s 2021 pre-CO-RE bytecode *fails*),
and **what new behavior / helper family it adds** to the evasion matrix.

How these plug in:
- **Static detectors** (`static-scan`, `ebpfkit-monitor`) analyze any sample's `.o` with **no
  execution** — building + statically scanning a sample is benign work.
- **VM detectors** need the sample to **load** on the guest — the modern CO-RE samples below are the
  win, since they run live where `ebpfkit` can't. Running one live is the **gated operator step**
  (run it in the isolated VM, feed via `isolated-vm/test.sh --obj` / `test-suite.sh --mal`, then
  analyze the logs). Never run a rootkit outside the disposable guest.

## Already in the study
- **ebpfkit** — baseline (done). Pre-CO-RE; does **not** load on modern kernels (XDP C2 exceeds the
  verifier). Usable with the static detectors; live run needs the XDP-exclusion path (see
  `docs/superpowers/plans/`). Baseline result: caught via `BpfProbeWriteUser` + `BpfOverrideReturn`.
- **bad-bpf** — static baseline **done** (2026-11-25). Build: `rootkits/bad-bpf/build.sh` →
  `mal/bad-bpf/` (auto-collected, per-program). Result: **5/7 caught** by `static-scan`; the two
  misses are real evasions of helper-based detection — `writeblocker` (`fmod_ret` return hijack, no
  helper) and `bpfdos` (`bpf_send_signal` DoS). `ebpfkit-monitor` errors on all 7 (can't parse
  modern libbpf BTF maps). See `rootkits/bad-bpf/README.md` and `results/bad-bpf-baseline.md`. Live
  load is the gated operator step.
- **TripleCross** (h3xduck) — static baseline **done** (2026-11-30). Fetched + clang-compiled
  `src/ebpf/kit.bpf.o` (12 programs) in a throwaway container; **nothing run**, XDP C2 never
  triggered. Result: **6/12 flagged at D2** — the syscall-hook read/write-user behaviors
  (read-falsify, dir-hide, timer backdoor, uprobe injection) all caught; the **XDP network backdoor
  is missed** (no watched helper — `xdp_adjust_tail`/`csum_diff`/ringbuf), a naturally-occurring
  off-helper-axis exit alongside bad-bpf's `fmod_ret`/`send_signal`. `ebpfkit-monitor` can't parse
  it (modern CO-RE BTF maps). Live load/trigger deferred to the gated VM step. See
  `results/triplecross-baseline.md`.

### Added as baselines 2026-12-08 (static scan — see `../results/baseline-rootkits.md`)
- **pamspy** (citronneur) — **done.** `rootkits/pamspy/build.sh`. Credential exfil via a uretprobe on
  `pam_get_authtok`, reading with generic `#4 bpf_probe_read` + ringbuf. **Fills the read/exfil gap.**
  Result: static-scan **caught**, but ebpfkit **base/V1 miss**, catch only at V2/V3 — a real read/exfil
  substitution evasion of narrow helper lists.
- **hide_ebpf** (alex0x90) — **done.** `rootkits/hide_ebpf/build.sh`. getdents64 file hiding via
  `#36 bpf_probe_write_user`; caught at every width.
- **boopkit** (Kris Nóva) — **done (static).** `rootkits/boopkit/build.sh`. `pr0be.safe` (write probe)
  caught at base (`#36`); `pr0be.xdp` (XDP backdoor) unparseable/off-axis like TripleCross's XDP;
  `pr0be.boop.c` needs glibc headers, excluded.
- **0xdvir/Rootkit-eBPF** — **could not build**: its `port_hider.c` redefines `inet_diag_sockid`,
  colliding with the modern 6.8 BTF `vmlinux.h`; needs a patched/trimmed `vmlinux.h`.

## Best next targets — modern, CO-RE, should load on the 6.8 guest

| Sample | Adds (behavior / helper family) | Effort | Notes |
|--------|---------------------------------|--------|-------|
| **bad-bpf** (pathtofile) | hide PID, add-root/sudo, overwrite `write()` buffers — all `bpf_probe_write_user`; small libbpf/CO-RE demos | **Lowest** | ✅ **Static baseline done** — `rootkits/bad-bpf/build.sh`; 5/7 caught, 2 natural evasions (`fmod_ret`, `bpf_send_signal`). *Not a full rootkit*. |
| **TripleCross** (h3xduck) | syscall-hook hiding + **XDP/TC network backdoor** + C2 + library injection | Medium-high | Fullest public rootkit; CO-RE so unlike ebpfkit it likely loads on 6.8. Already the planned second baseline in `README.md` ("not yet"). |
| **pamspy** | **credential exfiltration via `bpf_probe_read_user`** (uprobe on `pam_get_authtok`) | Low-med | A **read/exfil** behavior class the matrix doesn't cover yet — tests whether helper-based detection catches read-based malice, not just writes. |
| **alex0x90/hide_ebpf**, **0xdvir/Rootkit-eBPF** | file/process hiding (CO-RE kprobes); the latter also a keylogger + net backdoor | Low | Minimal, modern, loadable teaching PoCs. |

## Realism, harder to obtain
- **LinkPro** (Synacktiv, 2025, in-the-wild) — already mapped in `../docs/linkpro.md` (acquisition
  plan + hashes). Uses `bpf_override_return` (self-hide) + `getdents` buffer hiding. Highest realism;
  hardest to obtain (ITW malware).

## Skip / caution
- **boopkit** (Kris Nóva) — eBPF TCP backdoor, tested on 5.17; its network-trigger family may hit the
  same modern-verifier wall as ebpfkit's XDP. Worth a *static* scan; uncertain live.
- **KernelGhost** — README claims (hypervisor escape, placeholder `CVE-2023-XXXX`) look unverified;
  avoid.

## Why broaden the sample set
The thesis measures, per behavior, whether helper-based detectors catch malice and whether the
evasion variants slip past. More samples broaden the **baseline** coverage across helper families:
- write-into-user (hide/falsify) → `bad-bpf`, `hide_ebpf`, `0xdvir`, `ebpfkit` (`bpf_probe_write_user`)
- override-return (self-hide/block) → `LinkPro`, `ebpfkit` (`bpf_override_return`)
- **read/exfil** → `pamspy` (`bpf_probe_read_user`) — not currently covered
- network backdoor (XDP/TC) → `TripleCross`, `boopkit`, ebpfkit's XDP — the family that trips the
  modern verifier for pre-CO-RE code

## Recommended order
1. ~~**bad-bpf**~~ — ✅ static baseline done (2026-11-25); next step is the gated live load in the VM.
2. ~~**TripleCross**~~ — ✅ static baseline done (2026-11-30); XDP backdoor missed (off-axis); next step is the gated live load in the VM.
3. **pamspy** — adds the read/exfil axis.
4. **LinkPro** — real-world realism when obtainable.

## Sources
- TripleCross — <https://github.com/h3xduck/TripleCross>
- boopkit — <https://github.com/gmh5225/Linux-eBPF-backdoor-boopkit>
- 0xdvir/Rootkit-eBPF — <https://github.com/0xdvir/Rootkit-eBPF>
- LinkPro (Synacktiv) — <https://www.synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis>
- CyLab — eBPF rootkits vs MITRE ATT&CK — <https://cylab.be/publications/90/download/2026-analyzing-ebpf-rootkits-through-the-mitre-attck-framework.pdf>
- A. Fortuna — eBPF rootkits — <https://andreafortuna.org/2026/05/27/ebpf-rootkits/>
- (bad-bpf and pamspy: find the current upstream repos; not linked here as the search did not return canonical URLs.)
