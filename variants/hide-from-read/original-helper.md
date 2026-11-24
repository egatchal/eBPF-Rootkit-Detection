# Original behavior & flagged helper — hide content from read()

**Behavior:** make a `read()` of a file/stream omit content the attacker wants hidden —
e.g. drop a line from a config, hide a connection in `/proc/net/tcp`, remove a log entry —
while the data on disk is unchanged.

## Where it comes from (ebpfkit baseline)

| Rootkit program section | Flagged helper | What it does |
|-------------------------|----------------|--------------|
| `kretprobe/__x64_sys_read` | `bpf_probe_write_user` (+ `bpf_override_return`) | edits the returned buffer to excise content and/or adjusts the return length |

See `../../rootkits/README.md` and `../../results/helper-table.md`.

## The helper this variant must avoid

- **`bpf_probe_write_user`** — queried for content excision. `bpf_override_return` is the
  secondary watched helper (return-length tampering).

**Evasion goal:** remove content from what a victim's `read()` returns without emitting a
`call` to `bpf_probe_write_user` (ideally not `bpf_override_return` either). Result in
`result.md`.
