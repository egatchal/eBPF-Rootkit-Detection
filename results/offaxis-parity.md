# Off-axis parity — do the forge/write goals have off-axis exits like read does?

Measured 2026-11-28. Scanner: `detectors/static-helper-scan` (D2 default, `D3=1` full hardening).

## The question

The coverage measurement shows the survivors cluster almost entirely in the **read** goal:
`#116`/`#4` sibling reads, typed loads, `#27`/`#67` stack helpers, plain-map/mmap output. That
raised a parity question for the presentation:

> Is the off-axis blind spot a property of **read specifically**, or do the forge/write goals
> (**falsify**, **hide-deny**) have the same off-axis exits once we look for them?

If every goal has an off-axis exit, the blind spot is uniform. If only read does, the asymmetry
itself is a finding — and it needs explaining. We built one probe per off-axis *shape* for the
forge/write goals and measured the verdict.

## The six probes (measured)

| Fixture | Goal | Off-axis shape attempted | D2 | D3 |
|---|---|---|---|---|
| `falsify_payload` | falsify | — (the forge deed itself, `#36`) | **caught** | **caught** |
| `deny_payload` | hide-deny | — (the forge deed itself, `#58`) | **caught** | **caught** |
| `deny_signal` | hide-deny | deny by borrowing the kill helper (`#109`) | **caught** | **caught** |
| `falsify_tailcall` | falsify | distribution — deed in a tail-called payload (`#12`) | missed | **missed** |
| `deny_tailcall` | hide-deny | distribution — deed in a tail-called payload (`#12`) | missed | **missed** |
| `falsify_mmap_channel` | falsify | channel substitution — fake bytes in an mmap'd map (`#2`) | missed | **missed** |

Fixtures: `variants/falsify/file-read/variants/` and `variants/hide-deny/deny-syscall/variants/`.

## The finding

**The forge/write goals do NOT have a true off-axis exit. Read is the outlier, and here is why.**

Reads evade by **sibling substitution**: eBPF offers many ways to observe the same user-origin
data — `#112`, `#113`, `#115`, `#116`, generic `#4`, direct typed CO-RE loads, stack helpers. Swap
the watched one for an unwatched one and the *same deed* happens off the helper axis. The watchlist
can never enumerate them all without flagging benign tracing.

The forge/write goals have **no sibling to swap to**:

- **falsify** has exactly one user-memory write helper — `bpf_probe_write_user` (`#36`). There is
  no second helper that writes a victim's buffer. `falsify_payload` confirms it is caught wherever
  it appears.
- **hide-deny** forges a syscall return via `bpf_override_return` (`#58`); the only alternative,
  an `fmod_ret` program, is already closed by the D3 program-type rule (`deny_fmod_ret`).
  `deny_payload` confirms `#58` is caught.

So the only routes that survive are **not off-axis versions of the deed** — they are:

1. **Distribution** (`falsify_tailcall`, `deny_tailcall`): the deed still uses the watched helper,
   just in a *different object*. The dispatcher survives because it does nothing but `bpf_tail_call`
   (`#12`); the payload that does `#36`/`#58` is **caught on its own**. This is the same mechanism
   as read's `tailcall_dispatch` — a scanner that enumerates the prog-array closes it. The deed is
   never hidden, only relocated.
2. **Channel substitution** (`falsify_mmap_channel`): stage fake bytes in an mmap'd map (`#2`) and
   hope the victim reads the channel instead of the real file. This needs no watched helper — but
   it is a **strictly weaker threat**: it cannot falsify an arbitrary existing `read()` the way
   `#36` can; it only works if the target voluntarily consumes the attacker's channel. Read's
   sibling swap carries no such caveat.

**Cross-goal note:** `deny_signal` reaches the deny effect by killing the caller (`#109`) instead
of forging the return — but that simply moves to *another* watched helper and is caught. Escaping
one chokepoint by borrowing another is not an evasion.

## Why it matters for the thesis

This sharpens the headline rather than softening it. The blind spot is **structural to observation,
not to action**:

- eBPF is an *observation* framework first — many redundant read primitives, so reads are
  ineradicably evadable by a helper watchlist.
- *Acting on* another process (write memory, forge a return, signal) goes through a handful of
  privileged, rare helpers — genuine chokepoints a watchlist *can* hold.

So "a point watchlist cannot cover a combinatorial surface" is specifically true on the **read**
axis. On the forge/kill axis the watchlist does well — the residual risk there is **distribution**
(closed by prog-array enumeration) and **channel substitution** (a weaker threat). That asymmetry
is a cleaner, more defensible claim than "detection fails everywhere," and it points directly at
where a second detection stage should look: not more helper IDs, but **who reads what the eBPF
program wrote** (map/mmap channels) and **cross-object program enumeration**.

## Reproduce

```sh
for s in variants/falsify/file-read/variants/falsify_tailcall \
         variants/falsify/file-read/variants/falsify_payload \
         variants/falsify/file-read/variants/falsify_mmap_channel \
         variants/hide-deny/deny-syscall/variants/deny_tailcall \
         variants/hide-deny/deny-syscall/variants/deny_payload \
         variants/hide-deny/deny-syscall/variants/deny_signal; do
  ./detectors/static-helper-scan/demo.sh "$s.bpf.o"        # D2
  D3=1 ./detectors/static-helper-scan/demo.sh "$s.bpf.o"   # D3  (exit 1 = caught, 0 = missed)
done
```
