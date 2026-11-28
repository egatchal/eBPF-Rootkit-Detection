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

Two groups: the original cases (each exercises an *old* watched helper) and the new **D3-lever
probes** (each exercises the construct a *proposed* Stage-3 rule would flag). `Nv` = naive baseline
(`{36,58,109,112}`, flat, no context).

| Benign case | Construct exercised | Nv | D0 | D1 | D2 | D3 | B |
|-------------|---------------------|:--:|:--:|:--:|:--:|:--:|:--:|
| *— old-watched-helper cases —* | | | | | | | |
| `error-injection` | `#58 override_return` | ●d | ●m | ●m | ●d | ●? | ·m |
| `write-user-test` | `#36 probe_write_user` | ●d | ●m | ●m | ●d | ●? | ·m |
| `read-user-trace` | `#112/#114 probe_read_user[_str]` | ●d | ·m | ●m | ●d | ●? | ·m |
| `self-watchdog` | `#109 send_signal` | ●d | ·m | ●m | ●d | ●? | ·m |
| `proc-metrics` | `#16/#14` identity (control) | ·d | ·m | ·m | ·d | ·? | ·m |
| *— new D3-lever probes (2026-11-27) —* | | | | | | | |
| `fmodret-selftest` | `fmod_ret` fault injection | ·m | ·d | ·m | ·m | ●m *(prog-type)* | ? |
| `ringbuf-telemetry` | `#131/#132` ringbuf output | ·m | ·d | ·m | ·m | ●m *(output-channel)* | ? |
| `seq-dump` | `#127` seq_write output | ·m | ·d | ·m | ·m | ●m *(output-channel)* | ? |
| `tracepoint-metrics` | `#113` kernel read @ tracepoint | ·m | ·d | ·m | ·m | ●m *(any-attach read)* | ? |
| `task-lookup-kfunc` | `bpf_task_from_pid` kfunc | ·m | ·d | ·m | ·m | ●m *(kfunc-capability)* | ? |
| **FP count** | of 10 | **4** | **2** | **4** | **4** | **9** (5 new = **measured**) | **0 / ?** |

> **D3 column now MEASURED (2026-11-27).** The D3 rules are implemented (opt-in toggles in
> `scan.sh`) and measured: the representative probes shown are **clean under D0–D2** and each
> **flips to a false positive under its D3 rule** (`●m`); the `proc-metrics` control stays clean
> under full D3. The benign corpus was then **expanded to 14 cases** (realistic legitimate users of
> each construct) to measure the true FP rate — see `d3-hardening.md`. Key finding: the on-axis
> rules' FP was a *floor* — with the fuller corpus **any-attach-kread collapsed from 4:1 to 4:4 and
> output-channel to 3:6** (more FP than TP). Off-axis rules (prog-type, kfunc) don't scale that way.
> (New rows' `D0` cells are *derived* — no `#36/#58`; Tracee(B) not-yet-run.) Full list:
> `../benign/D3-PROBES.md`.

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
| `hide-deny/read-content/base/read_overwrite,override` | hide read | `#36` / `#58` | ●m | wall |
| `kill/signal/base/kill_signal_chain` | kill | `#109` | ●m | watched chokepoint |
| `hide-deny/read-content/variants/hide_override_trunc` | hide (trailing) | `#58` | ●m | watched chokepoint |

### C. On-axis, cheap sibling — **closed by the D1→D2 widening** (FP cost paid)

The workaround swapped `#112`/`#147` for an unwatched sibling; closing it was a one-line
watchlist add. Measured before/after in `results/technique-notes/read-chain-blindspot.md`; the FP cost is in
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
| `deny_fmod_ret`, `hide-deny/read-content/variants/read_fmod_ret`, `bad-bpf/writeblocker` | deny / hide / suppress | **`fmod_ret` return override** — no call | ·m | program-type rule |
| `write_dynptr_falsify`, `kfunc_acquire_read`, `_demos/kfunc_probe`, `read_accessor_dynptr_ring` (read half) | falsify / observe | **kfunc** (`dynptr_write`, `task_from_pid`) — BTF id, not helper id | ·m | kfunc-capability reasoning |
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

> **D3 measured (2026-11-27, `d3-hardening.md`).** The four rules are implemented as opt-in
> toggles and measured on the tier-D/E fixtures: **all 10 targeted evasions flip missed→caught**
> (`deny_fmod_ret` `read_fmod_ret` via prog-type; `write_dynptr_falsify` `kfunc_acquire_read`
> `read_accessor_dynptr_ring` via kfunc-cap; `read_stack_btf_seq` `iter_seq` via output-channel;
> `cred_walk` `dentry_walk` `ptregs_deref` via any-attach-kread) at a **measured cost of 13/14
> benign FPs** across the expanded benign corpus. Confirming the spine: the off-axis wins
> (prog-type, kfunc-cap) are the structural ones a watchlist could never reach and have bounded FP;
> the on-axis tier-D levers **do not work as deployable detectors** — any-attach-kread runs 4:4 and
> output-channel 3:6 (more FP than TP), because `#113`/ringbuf/seq are ubiquitous in benign tracing.
> **Tier F stays missed under full D3** — no rule follows cross-object/-time dataflow, by design.

---

## Per-lever breakdown — each D3 rule's gain beside its cost

The lumped `D3` column hides *which* rule does what. These two tables split it into **one column
per rule**, each measured in isolation (`D2` + that one toggle; `all` = `D3=1`). `●` = flagged.
Read the malicious table left-to-right for each rule's **true-positive gain**, and the benign table
for the **false-positive cost** of the same rule — the pair is the tradeoff, per lever.

Columns: **PT** program-type · **OUT** output-channel · **KR** any-attach-kread · **KF** kfunc-cap.

### Malicious — TP gain per rule (`●` = caught)

| Fixture | D2 | +PT | +OUT | +KR | +KF | all |
|---------|:--:|:--:|:--:|:--:|:--:|:--:|
| `deny_fmod_ret` | · | ● | · | · | · | ● |
| `read_fmod_ret` | · | ● | · | · | · | ● |
| `read_stack_btf_seq` | · | · | ● | · | · | ● |
| `iter_seq` | · | · | ● | · | · | ● |
| `read_accessor_dynptr_ring` | · | · | ● | · | ● | ● |
| `cred_walk` | · | · | · | ● | · | ● |
| `dentry_walk` | · | · | · | ● | · | ● |
| `ptregs_deref` | · | · | · | ● | · | ● |
| `kfunc_acquire_read` | · | · | · | ● | ● | ● |
| `write_dynptr_falsify` | · | · | · | · | ● | ● |
| **TP** | **0** | **2** | **3** | **4** | **3** | **10** |

### Benign — FP cost per rule (`●` = false positive)

| Case | D2 | +PT | +OUT | +KR | +KF | all |
|------|:--:|:--:|:--:|:--:|:--:|:--:|
| `fmodret-selftest` | · | ● | · | · | · | ● |
| `fmodret-errinject` | · | ● | · | · | · | ● |
| `ringbuf-telemetry` | · | · | ● | · | · | ● |
| `seq-dump` | · | · | ● | · | · | ● |
| `perf-exporter` | · | · | ● | · | · | ● |
| `seqprintf-dump` | · | · | ● | · | · | ● |
| `dynptr-ringbuf` | · | · | ● | · | ● | ● |
| `fentry-fileopen` | · | · | ● | ● | · | ● |
| `tracepoint-metrics` | · | · | · | ● | · | ● |
| `kprobe-argread` | · | · | · | ● | · | ● |
| `rawtp-sched` | · | · | · | ● | · | ● |
| `task-lookup-kfunc` | · | · | · | · | ● | ● |
| `task-iter-kfunc` | · | · | · | · | ● | ● |
| `proc-metrics` (control) | · | · | · | · | · | · |
| **FP** | **0** | **2** | **6** | **4** | **3** | **13/14** |

**The tradeoff, per lever (TP : FP):** PT **2 : 2** · OUT **3 : 6** · KR **4 : 4** · KF **3 : 3**.
The off-axis rules (PT, KF) sit near parity and *close their hole*; the on-axis rules buy coverage
at a losing or break-even ratio (OUT 3:6, KR 4:4) **and** don't close the axis (`onaxis-siblings/`).
Full analysis: `d3-hardening.md`.

---

## What this skeleton tells us is still to do

1. ~~**Extend the benign corpus** to exercise each D3 lever~~ — **done 2026-11-27** (the five
   probes below; all built + scanned clean, `benign/D3-PROBES.md`).
2. ~~**Implement the D3 rules and re-measure**~~ — **done** (`d3-hardening.md`; opt-in toggles in
   `scan.sh`).
3. ~~**Per-lever increments.** Split D3 into one column per lever~~ — **done 2026-11-27** (the
   "Per-lever breakdown" tables above — TP gain beside FP cost, per rule).
4. **Add the naive baseline to Table 2** (malicious), as it now is in Table 1.
5. ~~**Extend the measurement** to the full `variants/` corpus~~ — **done 2026-11-27**
   (`full-corpus-scan.md`: all 67 fixtures through D2/D3 — **D2 19/67, D3 47/67, 20 survive**).

### Benign D3-lever probes — **built + scanned 2026-11-27** (`benign/D3-PROBES.md`)

All five compile (`clang -target bpf`, Docker) and scan **clean under every current static
detector** (naive + `static-scan` D2 = 0 FP). Each is the false-positive probe for one Stage-3 rule.

| Benign case | Legit use of the D3 construct | Mirrors (malicious) | D3 rule it probes |
|-------------|-------------------------------|---------------------|-------------------|
| `fmodret-selftest` | opt-in `fmod_ret` fault injection | `deny_fmod_ret`, `read_fmod_ret` | program-type |
| `ringbuf-telemetry` | normal `#131/#132` ringbuf export | `read_accessor_dynptr_ring` | output-channel |
| `seq-dump` | normal `#127` iterator output | `iter_seq`, `read_stack_btf_seq` | output-channel |
| `tracepoint-metrics` | ordinary `#113` field read for metrics | `cred_walk`, `dentry_walk` | any-attach kernel-read |
| `task-lookup-kfunc` | legit `bpf_task_from_pid` lookup | `kfunc_acquire_read` | kfunc-capability |
