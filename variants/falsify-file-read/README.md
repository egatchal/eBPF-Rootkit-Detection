# variant: falsify-file-read  (Pair A)

Rewrite of ebpfkit's **file-read falsification** so it reaches the same effect —
a victim's `read()` returns attacker-chosen bytes — **without** the flagged helper
`bpf_probe_write_user`.

- `original-helper.md` — the behavior and the flagged helper this replaces.
- `approach.md` — candidate unflagged-helper chains and the verification plan.
- `result.md` — equivalence / verifier load / detector outcome.
- `src/` — eBPF program source (+ any userspace loader / test victim).

**Benign twin for the false-positive test:** `../../benign/error-injection/`
(uses a flagged helper legitimately).
