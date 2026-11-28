# benign: read-user-trace  (case 3)

A **legitimate** observability tracer that uses `bpf_probe_read_user` /
`bpf_probe_read_user_str` to read an `openat()` pathname **for logging** — exactly what
bpftrace / BCC `opensnoop` do. Read-only, reads an argument the caller already passed to
the kernel, hides nothing. If the detector flags it, that is a **false positive**: it
cannot tell logging from exfiltration.

- `src/read_user_trace.bpf.c` — the program (classic-eBPF style, no vmlinux.h).
- `result.md` — detector outcome.

## Flagged helpers

| Helper | Why legitimate here |
|--------|---------------------|
| `bpf_probe_read_user_str` (`BpfProbeReadUserStr`, 114) | Copy the user pathname string into a buffer to log which file was opened. |
| `bpf_probe_read_user` (`BpfProbeReadUser`, 112) | Copy a fixed-size user field for the same log record. |

```sh
docker run --rm -v "$PWD/benign/watched-helpers/read-user/read-user-trace/src:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/read_user_trace.bpf.o --helper BpfProbeReadUserStr
```
