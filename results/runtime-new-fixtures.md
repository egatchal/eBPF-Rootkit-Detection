# Runtime verdicts for the post-expansion fixtures (airtight completion)

Measured **2026-12-08**. The 2026-12-04 benchmark expansion (network packet-tamper family + kill /
channel variants) was never put through the runtime detectors in the committed per-fixture matrix
(`runtime-corpus.md`, 2026-11-29). This run closes that gap: every evasion fixture **not** already in
`runtime-corpus.tsv` was run through **bpftool** and **loadtime** in the same disposable 6.8 guest
(kernel 6.8.0-147-generic), via `isolated-vm/test.sh <detector> <path>`. Per-fixture verdicts:
`results/runtime-new-fixtures.tsv`.

## Environment note

These runs used a **native Docker daemon inside WSL2 Ubuntu** (nested virtualization enabled, so
`/dev/kvm` is exposed to containers) rather than Docker Desktop, which cannot pass `/dev/kvm`. Same
6.8 guest image and same detector scripts as the committed matrix, only the host Docker differs.

## Result

| Detector | new: caught | new: missed | new: error (didn't load) |
|----------|:-----------:|:-----------:|:------------------------:|
| bpftool  | 2 | 16 | 7 |
| loadtime | 2 | 12 | 11 |

**The only two catches are `override_fatal` (`#58 override_return`) and `write_corrupt`
(`#36 probe_write_user`)**: the two new fixtures that invoke a watched helper. Everything else is
missed (network skb helpers, kill `#109`, output channels, none on the `{#36,#58}` axis these two
detectors watch) or errors out as a load wall (so it is not in the 79 loadable set).

## Reconciliation, this backs the headline numbers

Committed matrix caught: bpftool **8**, loadtime **9**. Adding the two new catches: **bpftool 10,
loadtime 11**: exactly the aggregate `widened-watchlist.md` reports over the 79 loadable set. The
runtime columns in the figures are therefore **measured, not inferred**.

**Not run on the new fixtures:** tracee (behavioral), the new fixtures are helper-shaped and tracee
caught none of the original helper-shaped benchmark either, so its count is unchanged; a full tracee
re-run is optional. The `error` rows are load walls (verifier/attach), consistent with their
exclusion from the 79 loadable set.
