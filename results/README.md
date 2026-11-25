# results/

Measurements and tables produced by the project.

Contents:

- ✅ **helper-table.md** — watched vs. unwatched helpers and the capabilities each grants;
  feeds variant design.
- ✅ **baseline-ebpfkit.md** (+ raw `*.report.txt`) — detector result on the unmodified
  ebpfkit rootkit (**caught**). Serves as the baseline record. (TripleCross baseline is
  deferred to after the first variants, per `../rootkits/README.md`.)
- ✅ **false-positives.md** — benign programs using flagged helpers, across all three
  detectors (static detectors false-positive; behavioral does not).
- ✅ **evasion-matrix.md** — per-behavior detector outcome across all three target
  behaviors (falsify-file-read, hide-dirent, hide-from-read). **0 of 3 evade** as a
  pure-eBPF attack on an untouched victim; all reduce to the same `bpf_probe_write_user`
  wall. Reproduce with `../variants/scan-helpers.sh` and
  `../variants/falsify-file-read/strategy1-wall/test.sh`.
- ◻ **combinations.md** — whether detectors still recognize malice when multiple permitted
  helpers are combined. **Pending.**

The headline measurement: the number of behaviors that evade detection while remaining
functional and accepted by the verifier. **Current: 0 of 3** (see `evasion-matrix.md`); the
only escape is the weaker-threat-model Strategy 2, not yet built.

Also: ✅ **live-rootkit-testbed.md** — isolated disposable-VM testbed for the live detectors
(bpftool two-axis, Tracee behavioral). Plumbing **validated on benign eBPF only**;
genuine-ebpfkit live verdicts are **pending** (gated, operator-run). Does not change the
on-disk static claims above. Reproduce: `../isolated-vm/demo.sh --all`, or one detector x target via `../isolated-vm/test.sh`. The retired WSL2-era bpftool/Tracee benign results are preserved in `../isolated-vm/README.md` ("Historical result").
