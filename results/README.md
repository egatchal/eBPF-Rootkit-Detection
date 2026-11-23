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
- ◻ **evasion.md** — for each variant: functional-equivalence check, verifier load, and
  detector outcome (caught / missed). **Pending variants** (`../variants/`, not started).
- ◻ **combinations.md** — whether detectors still recognize malice when multiple permitted
  helpers are combined. **Pending variants.**

The headline measurement: the number of behaviors that evade detection while remaining
functional and accepted by the verifier.
