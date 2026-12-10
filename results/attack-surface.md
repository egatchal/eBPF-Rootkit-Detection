# Attack-surface analysis, reaching a goal by combining building blocks

> **Basis note.** This file maps how a goal is reached by combining building blocks, and it is
> current in that role. The `D2`/`D3` coverage tags on individual blocks are the earlier static-scan
> snapshot; roughly the old `D2` core maps to watchlist V1 and full `D3` to V2. For the authoritative
> per-attack verdict use [`attack-labels.csv`](attack-labels.csv) and
> [`ebpfkit-tiers.md`](ebpfkit-tiers.md). Files cited as `archive/...` live in [`archive/`](archive/).

The goal is fixed (e.g. *recover user-origin data that transits a kernel structure*). Many
**combinations** of building blocks reach it. A helper-ID detector watches a few specific blocks.
This doc maps the surface and tags each block **covered / uncovered** (and, if covered, by which
rule), so "coverage" becomes a region of a combination space rather than a list of samples.

Every verdict here is measured (Docker, the hardened scanner at `D2` and full `D3`); each block
names the sample that demonstrates it.

---

## 1. The core axis, same goal, **different helper function** (the meat)

Hold everything else fixed and change only the **read primitive**. This single stage already
defeats watchlisting, because the read helpers are interchangeable and the list can only name a
few. Recover the same bytes (an `openat` path / a syscall arg) with each:

| Read block | what it does | watched by | verdict | sample |
|------------|--------------|------------|:------:|---------|
| `#112` probe_read_user | read user memory | D2 core | **caught** | `benign/watched-helpers/read-user/read-user-trace`, `read-chain-blindspot` |
| `#114` probe_read_user_str | sibling of `#112` | D2 (widened) | **caught** | `read/syscall-args/variants/read_str_only` |
| `#148` copy_from_user | sibling | D2 (widened) | **caught** | `read/syscall-args/variants/copy_from_user` |
| `#4` generic probe_read **@ uprobe** | generic read | D2 (context) | **caught** | `read-chain-blindspot/mal pamspy` |
| `#4` generic probe_read **@ tracepoint** | same, other attach |, | **missed** | `read/syscall-args/variants/read_g4` |
| `#113/#115` probe_read_kernel **@ return probe** | kernel copy | D2 (context) | **caught** | `read/syscall-args/base/read_chain` |
| `#113/#115` **@ any other attach** | kernel copy | **D3** any-attach-kread | caught *(D3)* | `read/credentials/variants/cred_walk` |
| `#116` probe_read_kernel_str | kernel string read |, | **missed** | `read/syscall-args/variants/read_k116` |
| dynptr read **kfunc** | read via a kfunc (no id) | **D3** kfunc-cap *(only listed kfuncs)* | caught/evadable | `read/exfil/variants/read_accessor_dynptr_ring` |
| **typed loads (CO-RE)** | read with **no `call` at all** |, | **missed** | `read/syscall-args/variants/zerocall_fexit` |

**The arms race, measured.** `#112` caught → use `#113` (D3 catches) → use `#116` (missed) → use
`#4` at a tracepoint (missed) → drop to typed loads (missed, no call). Each detector round names one
more block; the next block over still reaches the goal. The read stage alone has ~10 interchangeable
blocks and three that **no helper rule can reach** (`#116`, generic `#4` off-context, typed loads).
This is why helper substitution is the main result: the goal is reached by *which helper you pick*,
and the picker always has another choice.

---

## 2. Additional levers, more dimensions on top of helper choice

Once helper substitution is established, the other stages multiply the surface further. Each is an
independent axis you can also vary:

- **Attach point**: the same read block runs at kprobe / tracepoint / uprobe / fentry / raw_tp /
  iter / timer. This is what turned a single D2 context rule (`#113` only at a return probe) into a
  blind spot at every other attach (`cred_walk`, `dentry_walk`), and why `D3_KREAD` had to widen to
  *any* attach, at a steep FP cost (`tracepoint-metrics`, `kprobe-argread`, `rawtp-sched`).
- **Output / exfil channel**: get the bytes out via `#2` map, ringbuf, seq, perf, `#87` queue-push,
  or a userspace-mmap'd map. `D3_OUTPUT` watches perf/seq/ringbuf; `#87` and a plain map still evade
  (`read/exfil/variants/out_queuepush`, `read/exfil/variants/map_producer`).
- **Program type (off-axis)**: reach deny/hide via the `fmod_ret` return override with **no helper
  at all** (`hide-deny/deny-syscall/variants/deny_fmod_ret`, `hide-deny/read-content/variants/read_fmod_ret`). Countered only by a
  program-type rule, not any watchlist.
- **Kfunc (off-axis)**: read/write/acquire via a kfunc (BTF id, not a helper id):
  `write_dynptr_falsify`, `kfunc_acquire_read`. Countered only by naming the kfunc.
- **Distribution**: split the chain across 3+ objects/maps (`relay_*`, `frag_*`), or across time
  (`timer_walk`, `toctou_*`), so no single program shows the goal. Not reachable by any single-object
  rule.

---

## 3. The surface as one map

A concrete attack = one block per stage (a path through the menus). The product of the menus is the
attack surface; the detector covers the shaded blocks only.

| Stage | Blocks (●=covered by D2/D3, ○=uncovered by any rule) |
|-------|------------------------------------------------------|
| target | ● `#14` pid · ● `#16` comm · ○ ns lookups |
| acquire | ● `#35` get_task · ○ task kfunc *(unless listed)* · ○ BTF walk |
| **read** | ● `#112` ● `#114` ● `#148` · ● `#4`@uprobe / ○ `#4`@tracepoint · ● `#113/#115` *(D3, any attach)* · ○ `#116` · ◐ dynptr kfunc · ○ typed loads |
| attach | ● return-probe *(D2)* · ● others *(D3 kread, at FP cost)* |
| output | ○ `#2` map · ● ringbuf/seq/perf *(D3)* · ○ `#87` queue · ○ mmap |
| program type | ● `fmod_ret` *(D3 prog-type)* · (normal kprobe/tp = n/a) |
| distribution | ○ cross-object · ○ cross-time |

**Takeaway.** Coverage is a *region* of a combinatorial surface, not a checklist. Helper
substitution alone (stage "read") keeps a goal reachable because the blocks are interchangeable and
three are off the helper axis entirely; the other stages multiply the paths further. A point
watchlist cannot cover a product space with off-axis exits, which is the structural result the
measurement establishes. See `archive/d3-hardening.md` (per-rule TP/FP), `results/technique-notes/onaxis-siblings.md` (the
substitution measured), and `archive/measurement-matrix.md` (the full grid).
