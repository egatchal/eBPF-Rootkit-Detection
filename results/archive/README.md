# results/archive/, provenance only

These files predate the final 62-attack framing used by the paper and the figures. They are
earlier snapshots of a growing attack set, measured at different denominators (82 samples on disk,
63 or 79 loadable, the D2/D3 static-scan hardening steps, the pre-whole-object runtime counts). They
are kept so the research trail stays readable, not because any current claim rests on them.

For every current number use the top-level results instead:

- `../attack-labels.csv`, the canonical per-attack verdict table (62 attacks, one row each).
- `../ebpfkit-tiers.md`, the four-watchlist coverage result (base / V1 / V2 / V3) and the figure basis.
- `../deed-positive-corpus.md`, how the 62 execution-verified attacks are defined.
- `../baseline-rootkits.md`, the real public rootkits measured as positive controls.

Where an archived file and a top-level file disagree, the top-level file and `attack-labels.csv` are
authoritative.

## What is here

- `cross-detector.md`, `full-corpus-scan.md`, the 82-sample / 63-loadable static-scan snapshots.
- `d3-hardening.md`, `measurement-matrix.md`, `widened-watchlist.md`, the D2/D3 hardening steps and
  the intermediate 79-program re-measurement.
- `evasion-matrix.md`, `evasion-taxonomy.md`, `offaxis-parity.md`, `mechanism-vs-effect.md`, the
  earlier on-axis / off-axis analysis, superseded by the substitution / fragmentation / semantic-gap
  / mixed classes in `../deed-positive-corpus.md`.
- `detector-logic-limits.md`, hardening notes on the in-repo static scanner's reasoning.
- `runtime-corpus.md`, `runtime-new-samples.md`, `runtime-new-samples.tsv`, the earlier runtime
  snapshots before the whole-object detector fix (the current runtime numbers live in
  `../attack-labels.csv`).
- `false-positives.md`, `false-positives-network.md`, `false-positives-realworld.md`, the early
  benign false-positive analyses before the 85-program measurement.
- `baseline-ebpfkit.md`, `bad-bpf-baseline.md`, `triplecross-baseline.md`, and the
  `baseline-ebpfkit-*.report.txt` raw dumps, the per-tool baselines consolidated into
  `../baseline-rootkits.md`.
- `live-rootkit-testbed.md`, the record of the disposable-VM harness for live detectors.
