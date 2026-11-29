# Detector logic limits — weaknesses in `static-helper-scan` beyond the watchlist

Most of the corpus shows **watchlist** gaps: an effect reached through a helper/kfunc/channel the
list does not name. This note records three weaknesses in the scanner's **logic** — places where
the problem is not "which ids are on the list" but *how the scanner reasons*. Each is phrased as a
hardening recommendation for the detector's authors (the defensive point of the project).

Scanner under discussion: `detectors/static-helper-scan/scan.sh`.

## 1. The prog-type rule is a single-entry list (demonstrated: `lsm_deny`, confirmed M at D2 and full D3)

`scan.sh:101` flags a return-override program type by matching one section prefix:
`keysec[key] ~ /^fmod_ret\//`. But "override a kernel decision via the program's return value" is a
*capability* with more than one program type behind it. A **BPF-LSM** hook
(`variants/hide-deny/deny-syscall/variants/lsm_deny.bpf.c`) returns a negative errno to deny an
operation — the same deny/disable effect as `#58 override_return` or an `fmod_ret` short-circuit —
with **no watched helper** (the return value is the mechanism) and in an `lsm/` section the rule
does not name. The classic object scans `(no calls)`; the loadable rewrite adds exactly one
plumbing call — `#16 bpf_get_current_comm`, the worker gate so the deed denies only the harness
worker — which is on no D2/D3 flag list, so the scanner still flags nothing even under full D3.

**Recommendation:** treat the prog-type signal as a *class* (return-value-driven decision hooks:
`fmod_ret`, `lsm`, and other decision callbacks), not a single prefix. Note the false-positive cost
is real and likely high: BPF-LSM is a *mainstream security mechanism*, so flagging all `lsm/`
programs would flag the defenders themselves — the same on-axis TP/FP tension the README documents.

## 2. Attach context is inferred from the ELF section name, which the loader can rename (robustness gap)

The context rules at `scan.sh:84-86` decide whether a ubiquitous read is suspicious purely from the
section-name string:
- `#4` generic read is flagged only when `sec ~ /^uprobe\/|^uretprobe\//`
- `#113/#115` kernel read is flagged only when `sec ~ /^kretprobe\/|^fexit\//`

But the ELF section name is **not** the authoritative attach point. libbpf chooses a default attach
from the section name, yet userspace can attach a program wherever it likes at load time
(`bpf_program__set_attach_target` / explicit attach), independent of the section string. So a
program that performs a `#4` user read while *named* `kprobe/...` or `tracepoint/...` — then attached
as a uprobe by its loader — never trips the uprobe context rule. The scanner trusts an
attacker-controlled label as if it were behavior. (At D3 the `any-attach-kread` rule removes the
section dependence for `#113/#115`, so this gap is widest for the `#4`/user-read context rule and at
D2 generally.)

**Recommendation:** do not treat the section name as ground truth for attach context. A static scan
cannot know the real attach point; pair it with the load-time/runtime detectors
(`isolated-vm/`, `bpftool`/`tracee`/`loadtime`), which observe the attach as it actually happens.

## 3. Static ELF scope excludes programs that do not exist until load time (scope limitation)

A static scan can only inspect the instruction sections present in the object it is given. Two
corpus techniques already exploit this — the `tail_call` prog-array split and the cross-object
distribution fixtures (`map_producer`/`map_consumer`, `relay_a`, `toctou_record`), each `M✗` because
the whole behavior is never in one scanned object. The general form is broader: eBPF has mechanisms
to bring instructions into the kernel that are not in any statically analyzed `.o` at scan time.
Whenever that happens, a helper-ID scan has nothing to key on, by construction — no watchlist change
can recover it.

**Recommendation:** treat static helper scanning as a *first filter*, not a complete control. It is
cheap and catches the naive cases, but programs assembled, split, or introduced at runtime are
outside its input set. Coverage for those requires observing load/run (the gated `isolated-vm/`
harness), which is why the project keeps both static and dynamic detectors.

---

## Summary

| # | Weakness | Kind | Shown by | Beats |
|---|----------|------|----------|-------|
| 1 | prog-type rule names only `fmod_ret` | list-too-narrow | `lsm_deny` (built, confirmed) | full D3 |
| 2 | attach context inferred from renamable section string | trusts attacker label | prose (robustness) | D2 context rule |
| 3 | static scope excludes runtime-introduced / split programs | input-set limitation | prose + existing `tail_call`/distribution `M✗` | any watchlist |

These complement the watchlist findings in `technique-notes/name-list-vs-capability.md`. Together:
the scanner's lists can always be widened at rising false-positive cost (on-axis), while its
*reasoning* (prog-type as one prefix, section name as attach truth, ELF as the whole input) has
structural limits that widening a list does not address. Cross-ref: `attack-surface.md`,
`full-corpus-scan.md`, `d3-hardening.md`.
