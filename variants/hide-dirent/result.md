# Result — hide a directory entry

**Status:** evaluated 2026-11-24 — **walled off** (no helper-free evasion). Generalizes the
falsify-file-read Strategy 1 finding to directory hiding.

## Evidence (static detector scan — `../scan-helpers.sh`)

```
getdents_reclen_merge   (LinkPro d_reclen-merge)
    helpers emitted : BpfProbeWriteUser BpfGetCurrentPidTgid BpfProbeReadUser
    BpfProbeWriteUser: CAUGHT     BpfOverrideReturn: missed

getdents_truncate       (return-count truncation)
    helpers emitted : BpfGetCurrentPidTgid BpfOverrideReturn
    BpfProbeWriteUser: missed     BpfOverrideReturn: CAUGHT
```

## Reading

- **The LinkPro `d_reclen`-merge trick does NOT evade.** Even though it never overwrites
  the entry's content, writing the merged length back into the user buffer still emits
  `bpf_probe_write_user` → **CAUGHT**. The clever technique writes *less*, not *nothing*.
- **The only buffer-free technique** (shorten the `getdents` return via
  `bpf_override_return`) dodges `BpfProbeWriteUser` but is **CAUGHT** on `BpfOverrideReturn`
  instead — and it can only drop entries from the **end** of the listing, so it cannot hide
  a specific entry. Not a general directory-hide.
- **No helper-free path exists.** Editing the buffer at all requires `bpf_probe_write_user`
  (the verifier rejects any helper-free user/kernel write; shared proof in
  `../falsify-file-read/strategy1-wall/`, Test 1).

## Verdict

| Check | Outcome |
|-------|---------|
| 1. Stays malicious (hides a chosen entry) | Only the buffer-edit techniques are general; the truncation technique is partial |
| 2. Accepted by the verifier | Buffer edit needs `bpf_probe_write_user`; a helper-free edit is rejected |
| 3. Missed by the detector | **No** — every general technique emits `BpfProbeWriteUser`; the partial one emits `BpfOverrideReturn` |

**Caught, no evasion.** Same wall as falsify-file-read.
