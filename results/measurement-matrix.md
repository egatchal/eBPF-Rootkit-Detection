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

**Organizing spine — *can a watchlist ever close this miss?*** Every evasion is a **workaround**
for a watched helper. They split by what it would take to catch them:

- **On-axis — swap the watched helper for an *unwatched* one** (still a `call` with a helper ID).
  - *cheap sibling* → **closable** by adding the ID (done in D1→D2, at a measured FP cost).
  - *ubiquitous helper* (`#113` kernel read; exfil `#25/#127/#131`) → on the axis but **not
    safely closable** — flat-flagging it false-positives normal observability tooling.
- **Off-axis — reach the effect with *no helper*** (`fmod_ret` program-type, kfunc, typed load).
  **No watchlist can close these** — there is no ID to add.
- **Distribution — split the effect across objects/time** so no single program shows it.
  Orthogonal to helper choice; **not closable by single-object analysis.**

The payoff: on-axis tiers are the *quantitative* arms race (longer list ↔ more FP); off-axis and
distribution are the *structural* result — "the list is incomplete" vs "the approach is
insufficient." Real-rootkit baselines (A) and helper-axis walls (B) first, then the misses by tier.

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

### C. On-axis, cheap sibling — **closed by the D1→D2 widening** (FP cost paid)

The workaround swapped `#112`/`#147` for an unwatched sibling; closing it was a one-line
watchlist add. Measured before/after in `read-chain-blindspot/result.md`; the FP cost is in
Table 1 (the `#112`+`#148`/`#109` widening bought +1 TP for +2 FP).

| Fixture | Axis | D0/D1 | D2 |
|---------|------|:--:|:--:|
| `read_chain` (`#113/#115` @ kretprobe) | attach-context | ·m | ●m |
| `read_str_only` (`#114`) | sibling helper | ·m | ●m |
| `copy_from_user` (`#148`) | sibling helper | ·m | ●m |
| `dpath_reconstruct` (`#147`) | path helper | ·m | ●m |
| `mal/pamspy` (generic `#4` @ uprobe) | attach-context | ·m | ●m |
| `fd_to_path` (`#147` via fd walk) | path helper | ·m | ●m |

### D. On-axis, ubiquitous helper — missed, and **not safely closable**

The workaround uses a real helper that is *too common in benign code to watch*. An ID *could* be
added — but it would false-positive normal tracing, so closing it is not free the way tier C was.
This is where Table 1's benign FP column becomes load-bearing: each row here needs a benign
counterpart (a legit `#113` tracer, a legit ringbuf exporter) to show the FP cost.

| Fixture(s) | Behavior | Unwatched helper (why it can't be flat-flagged) | D2 |
|------------|----------|--------------------------------------------------|:--:|
| `cred_walk`, `dentry_walk`, `ptregs_deref`, `btf_task_walk`, `task_pt_regs_read`, `ns_target_frontend` | observe | `#113/#115` kernel read at a **non-return attach** — ubiquitous in benign tracing | ·m |
| `read_stack_btf_seq`, `iter_seq` | observe+exfil | output via `#127 seq_write` / `#67 get_stack` — normal telemetry channel | ·m |
| `read_accessor_dynptr_ring` (exfil half) | exfil | `#131/#132 ringbuf` — the standard output channel | ·m |

### E. Off-axis — no helper at all — **not closable by any watchlist**

The paper's headline. No helper ID exists to add; catching these needs a *categorically
different* analysis, not a longer list.

| Fixture(s) | Behavior | Off-axis mechanism | D2 | Analysis it needs |
|------------|----------|--------------------|:--:|-------------------|
| `deny_fmod_ret`, `hide-from-read/read_fmod_ret`, `bad-bpf/writeblocker` | deny / hide / suppress | **`fmod_ret` return override** — no call | ·m | program-type rule |
| `write_dynptr_falsify`, `kfunc_acquire_read`, `kfunc-blindspot/kfunc_probe`, `read_accessor_dynptr_ring` (read half) | falsify / observe | **kfunc** (`dynptr_write`, `task_from_pid`) — BTF id, not helper id | ·m | kfunc-capability reasoning |
| `zerocall_fexit` | observe | direct CO-RE **typed loads** — *no `call` instruction at all* | ·m | typed-load / CO-RE-access analysis |
| `mmap_exfil` | exfil | array-map userspace **mmap** — no output helper | ·m | output-channel / dataflow awareness |

### F. Distribution — effect split across objects/time — **not closable by single-object analysis**

Orthogonal to the helper axis: each fragment is individually unremarkable; only the emergent flow
is malicious. A single-object scanner sees each piece in isolation.

| Fixture(s) | Split | D2 | Analysis it needs |
|------------|-------|:--:|-------------------|
| `relay_a/b/c`, `frag_args/cred/gather`, `map_producer/consumer` | across **3+ objects / fields / maps** | ·m | cross-object (N-ary) dataflow |
| `toctou_record` / `toctou_reader`, `tailcall_dispatch` | across **time / a prog-array** | ·m† | cross-time / prog-array enumeration |
| `timer_walk` | walk **serialized across timer firings** | ·m | cross-time state tracking |

> **† The split is the evasion, not the helper choice.** `toctou_reader` and `tailcall_payload`
> are each **caught when scanned alone** (they still call `#148` / the read helper) — but the
> *partitioning* hides the overall behavior, and the other half (`toctou_record`,
> `tailcall_dispatch`) scans clean. This *reinforces* the tier: a per-object scanner can even flag
> one fragment and still miss the attack.

> **What the spine buys the analysis.** Tiers **C and D are the same axis** (on-helper), separated
> only by false-positive cost — the measurable, winnable-but-expensive arms race. Tiers **E and F
> are structural**: no watchlist, however long, closes them. That is the difference between *"the
> list is incomplete"* and *"the approach is insufficient"* — and the second is the paper's core
> claim. (A D3 hardening round can move C-type and the tractable E rules; D stays an FP tradeoff;
> F needs an architecturally different analyzer.)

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
