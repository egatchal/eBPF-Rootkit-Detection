# Approach — hide a directory entry without a watched helper

**Target effect:** a chosen entry does not appear in a `getdents`/`getdents64` listing.
**Must avoid:** `bpf_probe_write_user` (and ideally `bpf_override_return`).

The dirent buffer is filled by the kernel and lives in the caller's userspace memory.
Any way of removing an entry is one of two things, and each emits a watched helper:

| Candidate technique | What it does | Watched helper it needs | General? | Object |
|---------------------|--------------|-------------------------|----------|--------|
| Byte-overwrite (ebpfkit) | overwrite the entry bytes | `bpf_probe_write_user` | yes | — |
| `d_reclen`-merge (LinkPro) | bump preceding record's length to skip the entry | `bpf_probe_write_user` (still a buffer write) | yes | `src/getdents_reclen_merge.bpf.c` |
| Return-count truncation | shorten `getdents` return so the walker stops early | `bpf_override_return` | **no** — trailing entries only | `src/getdents_truncate.bpf.c` |

There is no fourth option: editing the buffer at all requires `bpf_probe_write_user`
(the verifier forbids any helper-free user/kernel write — proved behavior-agnostically by
`../falsify-file-read/strategy1-wall/`), and the only buffer-free lever is
`bpf_override_return`, which is also watched and cannot hide a specific interior entry.

**Conclusion (expected): walled off, same shape as falsify-file-read.** Evidence from the
static scanner is recorded in `result.md`.

Run the scanner (Docker only): `../scan-helpers.sh`.
