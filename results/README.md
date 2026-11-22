# results/

Measurements and tables produced by the project.

Planned contents:

- **helper-table.md** — permitted vs. restricted helper functions and the capabilities
  each provides that an attacker could exploit.
- **baseline.md** — detector results on the unmodified rootkits (confirming they are
  flagged).
- **evasion.md** — for each variant: functional-equivalence check, verifier load, and
  detector outcome (caught / missed).
- **false-positives.md** — whether benign programs using flagged helpers were falsely
  flagged.
- **combinations.md** — whether detectors still recognize malice when multiple permitted
  helpers are combined.

The headline measurement: the number of behaviors that evade detection while remaining
functional and accepted by the verifier.
