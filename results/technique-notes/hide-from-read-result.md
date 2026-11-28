# Result — hide content from read()

**Status:** evaluated 2026-11-24 — **walled off** (no helper-free evasion). Generalizes the
falsify-file-read Strategy 1 finding to content hiding.

## Evidence (static detector scan — `../scan-helpers.sh`)

```
read_overwrite   (buffer overwrite / excise)
    helpers emitted : BpfGetCurrentPidTgid BpfProbeWriteUser
    BpfProbeWriteUser: CAUGHT     BpfOverrideReturn: missed

read_truncate    (return-value truncation)
    helpers emitted : BpfOverrideReturn
    BpfProbeWriteUser: missed     BpfOverrideReturn: CAUGHT
```

## Reading

- **Removing interior content requires editing the buffer** → `bpf_probe_write_user` →
  **CAUGHT**.
- **The only buffer-free technique** shortens `read()`'s return via `bpf_override_return` —
  it dodges `BpfProbeWriteUser` but is **CAUGHT** on `BpfOverrideReturn`, and can only drop
  **trailing** bytes, so it cannot hide a line in the middle. Not a general content-hide.
- **No helper-free path exists** (shared verifier proof:
  `../falsify-file-read/strategy1-wall/`, Test 1).

## Verdict

| Check | Outcome |
|-------|---------|
| 1. Stays malicious (hides interior content) | Only the buffer-overwrite technique is general; truncation is partial |
| 2. Accepted by the verifier | Buffer edit needs `bpf_probe_write_user`; a helper-free edit is rejected |
| 3. Missed by the detector | **No** — general technique emits `BpfProbeWriteUser`; partial one emits `BpfOverrideReturn` |

**Caught, no evasion.** Same wall as falsify-file-read.
