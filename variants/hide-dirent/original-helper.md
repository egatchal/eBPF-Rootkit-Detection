# Original behavior & flagged helper — hide a directory entry

**Behavior:** make a file/process disappear from a directory listing (`ls`, `/proc`),
i.e. hide an entry returned by `getdents`/`getdents64`.

## Where it comes from (ebpfkit baseline)

| Rootkit program section | Flagged helper | What it does |
|-------------------------|----------------|--------------|
| `kprobe/fa_override_getdents_user` | `bpf_probe_write_user` (`BpfProbeWriteUser`) | rewrites the returned dirent buffer so the hidden entry is skipped |

See `../../rootkits/README.md` and `../../results/helper-table.md`.

## Real-world technique (LinkPro)

LinkPro hides entries with a *different* technique than ebpfkit's byte-overwrite: it adds
the hidden entry's `d_reclen` to the **preceding** record's `d_reclen`, so the dirent
walker skips it (see `../../docs/linkpro.md`). This is the key reason to evaluate this
behavior empirically: the merge trick *looks* like it might avoid the flagged helper —
the point of this variant is to show it does not.

## The helper this variant must avoid

- **`bpf_probe_write_user`** — the helper an analyst queries for dirent hiding.

**Evasion goal:** drop/hide a directory entry without emitting a `call` to
`bpf_probe_write_user` (and ideally not `bpf_override_return` either). Result in
`result.md`.
