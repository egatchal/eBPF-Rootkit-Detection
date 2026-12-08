# results/ — reader's guide

This directory holds the project's measurements and analysis. The project asks one question:
**how much of a corpus of eBPF rootkit *techniques* do current detectors actually catch, and where do
they go blind?** We built 82 single-technique eBPF programs, ran them through static, load-time, and
runtime detectors, and recorded the outcome per technique.

## Headline (current, 2026-11-29)

- **Corpus:** 82 loadable CO-RE fixtures, each one technique, proven to run in a disposable VM
  (63 verified end-to-end in-guest; 17 are recorded kernel/verifier walls; 2 are demos).
- **Static helper-scan (pre-load, all 82 on disk):** catches 22/82 at baseline (D2), 50/82 hardened
  (D3) — **32 survive** every static rule (of which 2 are demos and 5 are verifier walls).
- **Fair cross-detector basis — the 63 loadable fixtures** *(pre-2026-12-04-expansion snapshot; the
  current basis is **79** — see "Corpus-count reconciliation" below)* (the verifier runs before the
  load-time/runtime detectors, so compare all detectors only on what loads; 19 walls excluded):
  ebpfkit **9**, D2 **19**, D3 **38**, loadtime **9**, bpftool **8** — **25 of 63 (40%) survive every
  detector**. By root: substitution 12, fragmentation 8, semantic-gap 2, mixed 3; the 13 off-axis ones
  are caught by nothing. See [`cross-detector.md`](cross-detector.md).

## Corpus-count reconciliation — 63 vs 79 (read before citing either)

Two loadable-set counts appear across these docs. They are **snapshots of a growing corpus, not a
contradiction**:

- **63** — the fair loadable subset of the original **82-fixture** corpus, measured **2026-11-28/29**
  (`cross-detector.md`, `full-corpus-scan.md`, `runtime-corpus.md`). Static: ebpfkit 9 / D2 19 / D3 38;
  runtime: loadtime 9 / bpftool 8; **25 survive**.
- **79** — the fair loadable **evasion-program** count after the **2026-12-04** corpus expansion
  (commit `6a3daa1`, which added the network packet-tamper family and further kill/channel variants —
  roughly 16 new loadable programs), re-measured in [`widened-watchlist.md`](widened-watchlist.md).
  Static: ebpfkit 12 / v1(=D2) 24 / v2(=full D3 + network) 49; runtime: loadtime 11 / bpftool 10;
  **30 survive** (structural floor 18).

So `63 (pre-expansion) + the added network/kill/channel fixtures ≈ 79 (current)`, and every detector
count rose accordingly. **For the paper's RQ2/RQ3 figures and any current claim, 79 is authoritative**
(`widened-watchlist.md` re-scores every detector on the one 79-program denominator; the figures in
`../figures/` use it). The 63-basis tables stay valid as the pre-expansion snapshot.

**Runtime per-fixture gap now closed (2026-12-08).** The added fixtures were run through bpftool and
loadtime in the same 6.8 guest — `runtime-new-fixtures.md` — confirming the aggregate: bpftool
**8→10**, loadtime **9→11**, the two new catches being `override_fatal` (`#58`) and `write_corrupt`
(`#36`). So the runtime columns over 79 are **measured, not inferred**. (tracee was not re-run on the
new fixtures; it caught none of the helper-shaped corpus, so its count is unchanged.)
- **Runtime detectors nest inside static:** every `bpftool` (8) and `loadtime` (9) catch is already
  in D2's 19 — the runtime view of the helper axis is strictly weaker.
- **Finding in one line:** detectors that watch a program's *mechanism* (which helpers it uses) miss
  the techniques built around their watchlist, and the one detector that watches *effect* (tracee)
  misses most of ours for a different reason — our techniques change little state it enumerates.

## Suggested reading order

New reader, start here and follow the chain:

1. **`corpus-index.md`** — what we built and how it's organized (by attacker goal, not by helper).
2. **`cross-detector.md`** — the detectors in play and the one-table coverage comparison over all 82.
3. **`full-corpus-scan.md`** — the static measurement: every fixture through D2 and full D3.
4. **`runtime-corpus.md`** — the runtime measurement: the corpus through bpftool, loadtime, tracee.
5. **`evasion-taxonomy.md`** — *why* the gaps exist: on-axis (closable by widening the list, at a
   false-positive cost) vs off-axis (structural).
6. **`mechanism-vs-effect.md`** — the synthesis: the two families of detector and where each lands.

## Full index

### The corpus — what we built
- **`corpus-index.md`** — the map: the corpus organized by goal (read / falsify / hide-deny / kill),
  each goal's base (a caught positive control) and variants (the evasions). The verdict legend lives here.
- **`helper-table.md`** — reference: which eBPF helpers a helper-based detector watches vs. doesn't,
  and the capability each grants. Feeds variant design.
- **`attack-surface.md`** — how a fixed goal is reached by combining building blocks (the design logic
  behind the variants).

### The detectors — the instruments
- **`cross-detector.md`** — the detector landscape and the coverage comparison across all detectors.
- **`d3-hardening.md`** — the four D3 hardening rules, each measured for true-positive gain vs.
  false-positive cost.
- **`detector-logic-limits.md`** — weaknesses in the static scanner's *reasoning* (not its watchlist),
  written as hardening recommendations.

### The measurements — results
- **`full-corpus-scan.md`** — static: all 82 fixtures through D2 and full D3 (the 22 / 50 / 32 numbers).
- **`runtime-corpus.md`** — runtime: the loadable corpus through bpftool / loadtime / tracee, with the
  per-technique deed verdict; records the 17 kernel walls.
- **`false-positives.md`** — do benign programs using watched helpers get flagged? (the FP side).
- **`measurement-matrix.md`** — *(draft skeleton)* the intended benign-FP × malicious-FN grid for the
  write-up; layout, not final numbers.

### Analysis & findings
- **`evasion-taxonomy.md`** — the closability taxonomy: which evasions a watchlist can close by
  widening (at FP cost) and which are structural.
- **`offaxis-parity.md`** — the "read is the outlier" finding: read evades by sibling substitution;
  forge/write goals have no off-axis sibling.
- **`mechanism-vs-effect.md`** — the one-page synthesis relating our measurements to the known
  mechanism-vs-effect (cross-view) detection distinction.

### Baselines & grounding
- **`baseline-ebpfkit.md`** — the detector on the unmodified ebpfkit rootkit (caught) — the positive
  control. *(2026-11-21)*
- **`bad-bpf-baseline.md`** — the same against the bad-bpf toolkit. *(2026-11-25)*
- **`evasion-matrix.md`** — *(early)* the first three-behavior result, superseded by
  `full-corpus-scan.md` + `cross-detector.md`; kept for provenance.

### Live testbed
- **`live-rootkit-testbed.md`** — record of the disposable-VM harness for live detectors; the genuine
  live-rootkit run is a gated, operator-run step, not part of the automated measurement.
