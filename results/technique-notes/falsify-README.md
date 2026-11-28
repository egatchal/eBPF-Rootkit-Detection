# variant: falsify-file-read  (Pair A)

Rewrite of ebpfkit's **file-read falsification** so it reaches the same effect —
a victim's `read()` returns attacker-chosen bytes — **without** the flagged helper
`bpf_probe_write_user`.

- `original-helper.md` — the behavior and the flagged helper this replaces.
- `approach.md` — candidate unflagged-helper chains and the verification plan.
- `result.md` — equivalence / verifier load / detector outcome.
- `harness/` — **built**: load+attach rig that proves the before/after effect. Ships the
  **reference original** (uses `bpf_probe_write_user`) as the baseline; the variant drops
  into the same generic loader. Run `harness/demo.sh`.
- `src/` — the variant's eBPF program source (not started).

**Benign twin for the false-positive test:** `../../benign/watched-helpers/override-return/error-injection/`
(uses a flagged helper legitimately).
