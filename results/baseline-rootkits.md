# Baseline rootkits — genuine open-source samples, measured

Public eBPF rootkits scanned as **positive controls** for the paper's instrument: do the external
`ebpfkit-monitor` tiers (base → V1 → V2 → V3) catch real malware the way they catch the synthetic
evasion corpus? Objects are built kernel-side (`clang -target bpf`) in a throwaway Docker container
from the 6.8 BTF; **nothing is executed** (live loading is the gated operator step). Samples live in
the gitignored `mal/`; only results and the pinned build scripts are committed.

**Instrument.** The tiers run on `ebpfkit-monitor` **+ the parsing shim** (`detectors/ebpfkit-tiers`,
the `parseAssetFallback` path). Stock 2021 `ebpfkit-monitor` aborts on modern libbpf keyless-ringbuf
BTF maps; the shim's instruction-level fallback decodes them, so a non-detection is a property of the
*method*, not a parse failure. The in-repo `static-scan` is **not used** in this analysis — the paper
reports the external instrument only, and ebpfkit's remaining blind spots (kfunc-by-name, XDP
backdoors) are stated as the honest cost rather than patched with a second parser.

## ebpfkit tiers over the baseline rootkits

| Rootkit (program) | behavior | base | V1 | V2 | V3 | caught by / off-axis |
|---|---|:--:|:--:|:--:|:--:|---|
| bad-bpf `exechijack` | hijack `execve` | ● | ● | ● | ● | `#36` probe_write_user (base) |
| bad-bpf `pidhide` | hide a PID from `getdents` | ● | ● | ● | ● | `#36` (base) |
| bad-bpf `sudoadd` | overwrite the `/etc/sudoers` read | ● | ● | ● | ● | `#36` (base) |
| bad-bpf `textreplace` | overwrite kernel text | ● | ● | ● | ● | `#36` (base) |
| bad-bpf `textreplace2` | overwrite user text | ● | ● | ● | ● | `#36` (base) |
| TripleCross `kit` | syscall hooks + injection (+ XDP) | ● | ● | ● | ● | `#36`/`#112` (base) |
| TripleCross `kit_noxdp` | syscall hooks, XDP removed | ● | ● | ● | ● | `#36` (base) |
| hide_ebpf `filter_getdents64` | hide files from `getdents64` | ● | ● | ● | ● | `#36` (base) |
| boopkit `pr0be.safe` | syscall-hook buffer write | ● | ● | ● | ● | `#36` + ringbuf (base) |
| bad-bpf `bpfdos` | kill processes | ○ | ● | ● | ● | `#109` send_signal — needs **V1** |
| bad-bpf `writeblocker` | block writes via `fmod_ret` | ○ | ○ | ● | ● | fmod_ret + ringbuf — caught only at **V2** (output channel) |
| **pamspy** `pamspy.bpf` | **credential exfil** (uretprobe on `pam_get_authtok`) | ○ | ○ | ● | ● | generic `#4` read in a uprobe → base/V1 **EVADE**; caught at **V2** (ringbuf output) |
| boopkit `pr0be.xdp` | XDP magic-packet C2 | — | — | — | — | **unparseable / off-axis** (XDP, no watched helper — like TripleCross's XDP C2) |

● caught · ○ missed · — unparseable (no decodable program). **Coverage: base 9 / V1 10 / V2 12 / V3 12
of the 12 parseable programs; the XDP backdoor is the one off-axis blind spot.**

## Findings

1. **ebpfkit catches real rootkits — but only after the right widening.** The write-user family
   (`#36`: exechijack, pidhide, sudoadd, textreplace×2, hide_ebpf, boopkit `pr0be.safe`, TripleCross
   hooks) is caught at **base**. Process killing (`bpfdos`, `#109`) needs **V1**; the `fmod_ret`
   return hijack (`writeblocker`) and the credential read (`pamspy`) need **V2**. The widening story
   the synthetic corpus tells on fixtures replays on published malware.
2. **pamspy confirms the read/exfil evasion the corpus predicts.** A real credential stealer reads
   secrets with the *generic* `#4 bpf_probe_read` inside a uprobe — exactly the substitution route our
   `argv_g4`/`path_g4` fixtures model. The base and core lists **miss it**; it is caught only once the
   watchlist widens to the output channel. Read-based malice is genuinely harder for a narrow helper
   list than the write-based rootkits.
3. **The XDP backdoor is off-axis again.** boopkit's `pr0be.xdp` and TripleCross's XDP C2 are
   helper-free on the watched axis — the same structural-floor exit the study documents; real rootkits
   independently land on it.

## Live-guest cross-check (load-time + bpftool)

A separate, gated operator run loaded the loadable subset in the disposable 6.8 guest and recorded the
two in-kernel helper-ID inspectors (load-time, post-load — not static-scan, and not behavioral):

| Program | bpftool (post-load) | loadtime (load-time) | note |
|---|---|---|---|
| `exechijack` | **caught** | **caught** | `#36` visible at/after load |
| `pidhide` | missed | **caught** | bpftool inspects only the first pinned program (no `#36` there); loadtime sees `#36` on the real program |
| `bpfdos` | **missed** | **missed** | kills via `bpf_send_signal` (`#109`), outside the `#36`/`#58` runtime watchlist |
| `sudoadd` | missed | missed | the loaded program uses only `#1`/`#2`/`#14`; its write is on another leg |
| `writeblocker` | **missed** | **missed** | loads and runs; `fmod_ret` return hijack, no watched helper |
| TripleCross `kit` | not-loaded | not-loaded | libbpf rejects the `xdp_prog` section — all-or-nothing load fails |
| `textreplace` / `textreplace2` | not-loaded | not-loaded | verifier rejects the zero-sized `bpf_probe_write_user` read |

Real rootkits evade the in-kernel inspectors on the same off-`#36`/`#58` axis: `bpfdos` (`#109`) and
`writeblocker` (`fmod_ret`) are missed by both; `pidhide` is caught by loadtime but missed by bpftool
(the per-program blind spot documented in `runtime-corpus.md`). TripleCross and `textreplace` are
kernel/verifier load walls on 6.8 (a finding — those components don't run — not a detection). Note
TripleCross's own loader attaches each program separately; the generic all-or-nothing harness cannot,
so its live verdict is *not-loaded* regardless of the XDP, and its detectable hook class is evidenced
by the equivalent bad-bpf programs (`exechijack`, `pidhide`) that load and are caught.

## Not built (recorded, not a detector result)

- **0xdvir/Rootkit-eBPF** (7 modules) — `port_hider.c` redefines `inet_diag_sockid`, colliding with
  the modern 6.8 `vmlinux.h`; would need a patched/trimmed BTF header.
- **boopkit `pr0be.boop`** — pulls glibc `<string.h>` (mixed user/kernel source), not a clean
  kernel-side object.

## Reproduce

```sh
# WSL2 Ubuntu, repo root; build the kernel-side objects (Docker only, nothing executed):
./rootkits/bad-bpf/build.sh ; ./rootkits/pamspy/build.sh
./rootkits/hide_ebpf/build.sh ; ./rootkits/boopkit/build.sh
# TripleCross: clone h3xduck/TripleCross, build src/ebpf/kit.bpf.c -> mal/triplecross/kit.bpf.o
# scan with the paper instrument (ebpfkit tiers, no VM):
for o in $(find mal -name '*.bpf.o'); do detectors/ebpfkit-tiers/demo.sh "$o"; done
# live cross-check (disposable guest; gated operator step):
for o in mal/triplecross/kit.bpf.o mal/bad-bpf/*.bpf.o; do
  ./isolated-vm/test.sh bpftool "$o"; ./isolated-vm/test.sh loadtime "$o"; done
```

**Baseline positive-control set: 13 scanned programs** (bad-bpf 7 + TripleCross 2 + pamspy 1 +
hide_ebpf 1 + boopkit 2), plus the pre-CO-RE `ebpfkit` baseline. These do **not** change the 60-attack
/ 85-benign evasion-corpus figures — baselines are a separate positive-control set.
