# benign: write-user-test  (case 2)

A **legitimate** eBPF program that uses the headline flagged helper
`bpf_probe_write_user` for a documented purpose: **userspace fault injection into the
test process's own buffer**. Opt-in (gated to the `wtest` process), self-targeted, hides
nothing, tampers with no other process. If the detector flags it, that is a **false
positive** — it keys on the helper, not intent.

This is the benign twin of the malicious evasion target
`../../variants/falsify/` (Pair A) — same helper, opposite intent.

- `src/self_write_test.bpf.c` — the program (classic-eBPF style, no vmlinux.h).
- `result.md` — detector outcome.

## Flagged helper

| Helper | Why legitimate here |
|--------|---------------------|
| `bpf_probe_write_user` (`BpfProbeWriteUser`, id 36) | Writes a fault sentinel into the caller's **own** read buffer so the test program can exercise its corrupted-input / parse-error paths. A debugger or hot-patch tool uses the same primitive on a process it owns. |

```sh
# Will it flag a legitimate self-write? (expected: yes -> false positive)
docker run --rm -v "$PWD/benign/watched-helpers/write-user/write-user-test/src:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/self_write_test.bpf.o --helper BpfProbeWriteUser
```
