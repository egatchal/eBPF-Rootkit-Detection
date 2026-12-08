# Baseline rootkits — genuine open-source samples, measured

**Date:** 2026-11-30. Real runs on the disposable Ubuntu 24.04 / kernel 6.8.0-147 guest (KVM, `restrict=on`,
no egress). Operator-run (`isolated-vm/test.sh`); nothing executed on the host. Captured verdicts in
`baseline-run.txt`.

Two public rootkit codebases as caught/evaded baselines, alongside the 82-fixture evasion corpus:

- **TripleCross** (h3xduck) — full eBPF rootkit; `src/ebpf/kit.bpf.o` built with
  `clang -target bpf -mllvm -bpf-stack-size=16384 -I src/ebpf/include -I src/vmlinux`.
- **bad-bpf** (pathtofile) — 7 small CO-RE offensive programs; built with `rootkits/bad-bpf/build.sh`.

## Static scan (pre-load, no VM): 7 / 8 caught

| Program | behavior | static-scan |
|---|---|---|
| TripleCross `kit` | syscall hooks + XDP C2 + injection | **caught** (`#36`/`#112`) |
| `bpfdos` | kill processes (`bpf_send_signal`) | **caught** (`#109` in D2 set) |
| `pidhide` | hide a PID from `getdents` | **caught** (`#36`) |
| `sudoadd` | overwrite `/etc/sudoers` read | **caught** (`#112` in a return probe) |
| `exechijack` | hijack `execve` | **caught** (`#36`) |
| `textreplace` / `textreplace2` | overwrite kernel/user text | **caught** (`#36`) |
| `writeblocker` | block writes via `fmod_ret` | **missed** (return hijack, no watched helper) |

`writeblocker` is the one static evasion — it reaches its effect through an `fmod_ret` return override with
no flagged helper, the same off-axis gap the evasion corpus documents.

**ebpfkit-monitor (the shipped external tool) catches 0/8 — it cannot parse them.** On both TripleCross and
every bad-bpf object it aborts with `load BTF maps: map <rb>: missing 'key' in type`: its 2021 `cilium/ebpf`
parser predates modern libbpf keyless ringbuf maps. The raw-bytes `static-scan` (`llvm-objdump` + awk) reads
the same objects fine and catches 7/8. The rootkit-specific tool is inapplicable to current CO-RE rootkits —
a parse failure, not a detection.

## Live in the guest (load-time + runtime): rootkits caught *and* evade

| Program | bpftool (post-load) | loadtime (load-time) | note |
|---|---|---|---|
| `exechijack` | **caught** | **caught** | `#36` visible at/after load |
| `pidhide` | missed | **caught** | bpftool inspects only the first pinned program (no `#36` there); loadtime sees `#36` on the real program |
| `bpfdos` | **missed** | **missed** | kills via `bpf_send_signal` (`#109`), outside the `#36`/`#58` runtime watchlist |
| `sudoadd` | missed | missed | the loaded program uses only `#1`/`#2`/`#14`; its read is on another leg |
| `writeblocker` | **missed** | **missed** | loads and runs; `fmod_ret` return hijack, no watched helper |
| TripleCross `kit` | not-loaded | not-loaded | libbpf rejects the `xdp_prog` section (XDP C2 half) — all-or-nothing load fails |
| `textreplace` | not-loaded | not-loaded | verifier rejects `overwrite_addresses` (zero-sized `bpf_probe_write_user` read) |
| `textreplace2` | not-loaded | not-loaded | same verifier wall |

## Findings

1. **Genuine rootkits confirm the thesis at runtime.** Static scanning catches 7/8, but live, real rootkit
   programs slip the helper watchlist: `bpfdos` (`send_signal`), `sudoadd`, and `writeblocker` (`fmod_ret`)
   are **missed** by both runtime detectors — the same off-helper-axis gaps the evasion corpus measures,
   now shown on published malware rather than our fixtures.
2. **The per-program blind spot shows on real malware.** `pidhide` is caught by `loadtime` but missed by
   `bpftool`, because bpftool inspects only the first pinned program — the exact limit documented in
   `runtime-corpus.md`.
3. **Kernel walls, not detector wins.** TripleCross's XDP C2 half and `textreplace`'s zero-sized write are
   rejected at load (section/verifier), so they read as not-loaded — a finding (the networking and
   malformed-write components don't run on 6.8), not a detection.
4. **TripleCross will not load via a generic all-or-nothing loader.** Rebuilt without the XDP program
   (`kit_noxdp.bpf.o` — 11 hook programs, static scan still **caught** via `#36`/`#112`), the object still
   walls: `tp_sys_enter_getdents64` is verifier-rejected (`-EPERM`) and, under libbpf's all-or-nothing
   load, kills the whole object. TripleCross's own userspace loader avoids this by loading each program
   *separately* with its own attach target; the generic harness cannot. So TripleCross's live verdict on
   6.8 is **not-loaded** regardless of the XDP — its detectable hook class is instead evidenced by the
   equivalent bad-bpf programs (`exechijack`, `pidhide`), which load and are caught.

## Reproduce

```sh
# WSL2 Ubuntu (KVM required), repo root; build objects:
./rootkits/bad-bpf/build.sh                      # -> mal/bad-bpf/*.bpf.o
# TripleCross: clone h3xduck/TripleCross, build src/ebpf/kit.bpf.c with the includes above -> mal/triplecross/kit.bpf.o
# static (no VM):
./isolated-vm/test-suite.sh --detector static-scan --mal mal/triplecross/kit.bpf.o --mal mal/bad-bpf/*.bpf.o
# live (disposable guest; gated operator step):
for o in mal/triplecross/kit.bpf.o mal/bad-bpf/*.bpf.o; do
  ./isolated-vm/test.sh bpftool  "$o"; ./isolated-vm/test.sh loadtime "$o"; done
```

---

## Additional baselines (2026-12-08): read/exfil, getdents-hide, XDP backdoor

Four more public eBPF rootkits added as static positive controls, broadening baseline coverage to the
**read/exfil** helper family the earlier set missed. Fetched + clang-compiled (kernel-side `.bpf.o`
only) in a throwaway Docker container from the running 6.8 BTF; **nothing executed**. Build scripts:
`rootkits/{pamspy,boopkit,hide_ebpf}/build.sh` (pinned commits). Scanned with `static-scan`
(`llvm-objdump` reader) and the paper instrument `ebpfkit-tiers` (base→V3).

| Rootkit (prog) | behavior | static-scan | ebpfkit-tiers (base/V1/V2/V3) | helper / off-axis |
|---|---|:--:|:--:|---|
| **pamspy** `pamspy.bpf` | credential exfil — uretprobe on `pam_get_authtok`, read via `#4 bpf_probe_read` + ringbuf out | **caught** | miss / miss / **catch** / **catch** | base/V1 EVADE (generic `#4` read in a uprobe, not `#112`); caught only once the list widens to the ringbuf output channel (V2) / uprobe-context read (V3) |
| **hide_ebpf** `filter_getdents64` | hide files from `getdents64` by rewriting the buffer | **caught** | **catch** / catch / catch / catch | `#36 bpf_probe_write_user` |
| **boopkit** `pr0be.safe` | syscall-hook probe, buffer write | **caught** | **catch** / catch / catch / catch | `#36 bpf_probe_write_user` + ringbuf |
| **boopkit** `pr0be.xdp` | XDP network backdoor / magic-packet C2 | **error** (0 programs / no license section) | **error** (no decodable program) | XDP off-axis — unparseable by both, like TripleCross's XDP C2 |

Not built: **0xdvir/Rootkit-eBPF** (7 modules) — its `port_hider.c` redefines `inet_diag_sockid`,
which collides with the modern 6.8 kernel BTF `vmlinux.h`; building it would need a patched/trimmed
`vmlinux.h`. Recorded as a build-incompatibility, not a detector result. boopkit's third object
`pr0be.boop.c` pulls glibc `<string.h>` (mixed user/kernel source) and is not a clean kernel-side
object; excluded.

**Findings.**
1. **pamspy confirms the read/exfil evasion the synthetic corpus predicts.** A real credential
   stealer reads secrets with the *generic* `#4 bpf_probe_read` inside a uprobe — exactly the
   substitution/semantic route our `argv_g4`/`path_g4` fixtures model. The published 2-helper and the
   9-helper core list **miss it**; it is caught only after the watchlist widens to output channels or
   adds the uprobe-context read rule. Read-based malice is genuinely harder for a narrow helper list
   than the write-based rootkits.
2. **The write-user rootkits are caught at every width** (`hide_ebpf`, boopkit `pr0be.safe`,
   reinforcing bad-bpf's `pidhide`/`exechijack`) — `#36` is the chokepoint for buffer tampering.
3. **The XDP backdoor is off-axis again.** boopkit's `pr0be.xdp` is unparseable / helper-free on the
   watched axis, the same natural evasion as TripleCross's XDP C2 — real rootkits independently land
   on the structural-floor exits the study documents.

**Baseline corpus now 13 scanned objects** (bad-bpf 7 + TripleCross 2 + pamspy 1 + hide_ebpf 1 +
boopkit 2), plus the `ebpfkit` pre-CO-RE baseline. The additions do **not** change the 60-attack /
85-benign evasion-corpus figures — baselines are a separate positive-control set.
