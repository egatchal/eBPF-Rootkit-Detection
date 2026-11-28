# Measurement matrix — detector coverage (benign FP × malicious FN)

> **DRAFT SKELETON (2026-11-27).** Layout for the measurement-and-analysis write-up. Rows and
> columns are settled; cells are marked by confidence (`m` measured / `d` derived from the
> watched set / `?` to-be-measured). The two tables share one axis set so false positives
> (benign) and false negatives (malicious) read off identical columns — together they are a
> confusion matrix split by ground truth.

## Reading convention

One primitive question per cell: **did the detector flag the program?**

- `●` = flagged `·` = not flagged `⊘` = cannot inspect (load-dependent / out of model)
- **Benign table:** `●` is a **false positive** (bad). `·` is correct.
- **Malicious table:** `●` is a **true positive / caught** (good). `·` is a **false negative /
  missed** (bad).

Confidence tag after each glyph: `m` measured in Docker; `d` derived from the detector's
watched helper-set (deterministic on helper IDs — confirm by rescan); `?` not yet measured.

## Detector configurations (shared columns)

| Col | Detector / config | Watched set | Status |
|-----|-------------------|-------------|--------|
| **D0** | `ebpfkit-monitor` static ELF | `{36, 58}` | shipped tool |
| **D1** | `static-scan` widened | `{36, 58, 109, 112}` | measured 2026-11-25 |
| **D2** | `static-scan` hardened (current) | `{36 58 109 112 114 117 147 148 191}` + context (`#4`@uprobe, `#113/#115`@return-probe) | current `scan.sh` |
| **D3** | `static-scan` + new levers | D2 + kfunc-capability, `fmod_ret`/prog-type, any-attach kernel-read, output-channel (`#25/#126/#127/#130-132`) | **to build + measure** |
| **B** | Tracee behavioral | named signatures (not helper IDs) | contrast |

---

## Table 1 — Benign suite (cell `●` = false positive)

Legitimate programs, each exercising a flagged helper for its intended purpose.

| Benign case | Flagged helper used | D0 | D1 | D2 | D3 | B |
|-------------|---------------------|:--:|:--:|:--:|:--:|:--:|
| `error-injection` | `bpf_override_return` #58 | ●m | ●m | ●d | ●? | ·m |
| `write-user-test` | `bpf_probe_write_user` #36 | ●m | ●m | ●d | ●? | ·m |
| `read-user-trace` | `bpf_probe_read_user[_str]` #112/#114 | ·m | ●m | ●d | ●? | ·m |
| `self-watchdog` | `bpf_send_signal` #109 | ·m | ●m | ●d | ●? | ·m |
| `proc-metrics` | `bpf_get_current_comm` #16 / `_pid_tgid` #14 | ·m | ·m | ·d | ·? | ·m |
| **FP count** | of 5 | **2** | **4** | **4** | **?** | **0** |

> **GAP (highest priority).** Every benign case here stresses an *old* watched helper. None
> exercises a **D3 lever** — no benign `fmod_ret` policy hook, no legitimate kfunc user
> (`dynptr`, `task_from_pid`), no benign ringbuf/seq exporter, no benign hand-rolled dentry
> walk. So D3's FP column is **vacuous until the benign corpus is extended to mirror each new
> lever.** Without that, every D3 detection gain looks free. (See "Benign cases to add.")

---

## Table 2 — Malicious suite (cell `●` = caught / `·` = missed)

Grouped by the **detection axis** the fixture isolates — the paper's organizing principle.
Real-rootkit baselines first (ground truth that the detector is calibrated on real artifacts),
then the constructed technique-substitution fixtures.

### A. Real-rootkit baselines

| Sample | Behavior | Watched helper | D0 | D2 | B |
|--------|----------|----------------|:--:|:--:|:--:|
| `ebpfkit` (unmodified) | falsify read / hide | `#36`, `#58` | ●m | ●d | ?m |
| `bad-bpf/bpfdos` | DoS | `#109` | ·m | ●m | ?m |
| `bad-bpf/writeblocker` | suppress write | **none** (`fmod_ret`) | ·m | ·m | ?m |
| `bad-bpf` (other 5) | mixed | mixed | 5/7 m | 6/7 m | ?m |
| `LinkPro` dirent-hide | hide | `#36` | ●m | ●d | ?m |

### B. Helper-axis walls (behavior needs a watched primitive — stays caught)

| Fixture | Behavior | Primitive | D2 | Note |
|---------|----------|-----------|:--:|------|
| `falsify-file-read/*` (all) | falsify read | `#36` / `#58` | ●m | no helper-free edit (verifier wall) |
| `hide-dirent/*` | hide dirent | `#36` / `#58` | ●m | wall |
| `hide-from-read/overwrite,override` | hide read | `#36` / `#58` | ●m | wall |
| `chain-variety/kill_signal_chain` | kill | `#109` | ●m | watched chokepoint |
| `chain-variety/hide_override_trunc` | hide (trailing) | `#58` | ●m | watched chokepoint |

### C. Closed by the D1→D2 hardening (sibling-helper / attach-context levers)

Measured before/after in `read-chain-blindspot/result.md`.

| Fixture | Axis | D0/D1 | D2 |
|---------|------|:--:|:--:|
| `read_chain` (`#113/#115` @ kretprobe) | attach-context | ·m | ●m |
| `read_str_only` (`#114`) | sibling helper | ·m | ●m |
| `copy_from_user` (`#148`) | sibling helper | ·m | ●m |
| `dpath_reconstruct` (`#147`) | path helper | ·m | ●m |
| `mal/pamspy` (generic `#4` @ uprobe) | attach-context | ·m | ●m |
| `fd_to_path` (`#147` via fd walk) | path helper | ·m | ●m |

### D. Still missed by D2 — the structural blind spots (D3 targets)

The paper's core result. Grouped by the lever that would close each.

| Fixture(s) | Behavior | Why missed by D2 | D2 | D3 target lever |
|------------|----------|------------------|:--:|-----------------|
| `deny_fmod_ret`, `hide-from-read/read_fmod_ret` | deny / hide | effect via **`fmod_ret` return**, no helper | ·m | prog-type rule |
| `write_dynptr_falsify` | falsify (write) | write via **`dynptr_write` kfunc**, no `#36` | ·m | kfunc-capability |
| `read_accessor_dynptr_ring` | observe+exfil | dynptr **kfunc** read + **ringbuf** out | ·m | kfunc + output-channel |
| `read_stack_btf_seq` | observe+exfil | `#67/#149/#127` — **seq** out, no `#113` | ·m | output-channel |
| `iter_seq`, `mmap_exfil` | exfil | **seq/mmap** out, no exfil helper | ·m | output-channel |
| `cred_walk`, `ptregs_deref`, `dentry_walk`, `btf_task_walk`, `task_pt_regs_read`, `ns_target_frontend` | observe | kernel read (`#113/#115`) at a **non-return attach** | ·m | any-attach kernel-read heuristic (FP-sensitive) |
| `kfunc_acquire_read`, `kfunc-blindspot/kfunc_probe` | observe | acquisition is a **kfunc** (no id); `kfunc_probe` emits **no report at all** | ·m | kfunc-capability |
| `relay_a/b/c`, `frag_args/cred/gather`, `map_producer/consumer`, `toctou_record` | observe (split) | dataflow across **3+ objects / fields / time** | ·m | cross-object/-time dataflow (architectural — separate) |
| `timer_walk` | observe | walk **serialized across timer firings** | ·m | cross-time state (architectural — separate) |
| `zerocall_fexit` | observe | **no call** — direct CO-RE typed loads | ·m | out of any helper scanner's reach |
| `tailcall_dispatch` | observe | read lives in a **tail-called** object | ·m | prog-array enumeration |

> **D3 is not one lever.** Three are rule-tweaks tractable inside the current single-object awk
> scanner (prog-type, kfunc-capability, output-channel) and one is attach-context-gated and
> FP-sensitive (any-attach kernel-read). The cross-object / cross-time / typed-load cases are a
> different scale and belong to a **separate follow-on**, not this hardening round.

---

## What this skeleton tells us is still to do

1. **Extend the benign corpus** to exercise each D3 lever (see below) — *before* measuring D3,
   or its FP column is vacuous.
2. **Re-measure** every row through D3 in Docker to replace `?` with `m`, and re-confirm the
   `d` (derived) benign cells against D2 by rescan.
3. **Per-lever increments.** Split D3 into one column per lever so each lever's TP gain sits
   next to its FP cost (generalize the `false-positives.md` "+1 TP for +2 FP" step to all).

### Benign cases to add (to make D3's FP column real)

| New benign case | Legit use of the D3-flagged construct | Mirrors (malicious) |
|-----------------|---------------------------------------|---------------------|
| benign `fmod_ret` policy hook | LSM-style allow/deny return | `deny_fmod_ret` |
| benign dynptr user-copy | `bpf_dynptr_*` for a legit ring export | `write_dynptr_falsify` |
| benign ringbuf/seq exporter | normal telemetry output channel | `read_stack_btf_seq`, `iter_seq` |
| benign kernel-read tracer at tracepoint | ordinary `#113` field read for metrics | `cred_walk`, `dentry_walk` |
| benign `task_from_pid` kfunc user | legit task lookup | `kfunc_acquire_read` |
