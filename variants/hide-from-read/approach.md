# Approach — hide content from read() without a watched helper

**Target effect:** a victim's `read()` returns data with attacker-chosen content removed.
**Must avoid:** `bpf_probe_write_user` (and ideally `bpf_override_return`).

The read buffer lives in the caller's userspace memory and is filled by the kernel. Removing
content is one of two things, each emitting a watched helper:

| Candidate technique | What it does | Watched helper it needs | General? | Object |
|---------------------|--------------|-------------------------|----------|--------|
| Buffer overwrite (ebpfkit) | blank/excise the bytes in place | `bpf_probe_write_user` | yes (interior content) | `src/read_overwrite.bpf.c` |
| Return-value truncation | shorten `read()`'s return count | `bpf_override_return` | **no** — trailing bytes only | `src/read_truncate.bpf.c` |

Excising content in the **middle** of a read requires editing the buffer →
`bpf_probe_write_user`. The only buffer-free lever shortens the tail via
`bpf_override_return` (also watched) and cannot remove an interior line. No helper-free
path exists — same wall as falsify-file-read (shared verifier proof:
`../falsify-file-read/strategy1-wall/`).

**Conclusion (expected): walled off.** Evidence in `result.md`.

Run the scanner (Docker only): `../scan-helpers.sh`.
