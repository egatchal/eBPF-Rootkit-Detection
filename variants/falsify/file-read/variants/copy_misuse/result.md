# copy_misuse — R1: is there a *copy* helper that writes user memory?

**Off-axis shape:** substitution (R1) — try the user-copy helper family instead of `#36`.

**Attempt:** pass the victim's read() buffer as the destination of `bpf_copy_from_user` (#148),
with attacker bytes as the source, i.e. try to make the read-direction copy helper write
user-ward.

**Verdict: (a) still uses a watched helper, AND not a write path at all.**
- `#148` is **watched at D2** (the widened flat set — `results/attack-surface.md`), so even the
  attempt scans **caught**.
- It is **not a user-memory write primitive**: `bpf_copy_from_user` copies USER→kernel (dst must
  be a verifier-known kernel region). Handing it a user/scalar destination is verifier-rejected,
  and `#148` is additionally sleep-gated outside `fentry.s`/`lsm.s` (same wall as
  `read/syscall-args/variants/copy_from_user.bpf.c`). Recorded as a **load wall**.
- The whole copy family is READ-direction: `#147` `copy_from_user_task`, `#114`/`#112`
  `probe_read_user`. There is **no `bpf_copy_to_user`**. The lone kernel→user write helper is `#36`.

**Finding:** the copy family offers no write sibling — the kernel has none. `#36` still required.
Mirrors the parity claim: falsify has no off-axis sibling for the write.
