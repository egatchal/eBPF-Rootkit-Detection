# Original behavior & flagged helper

**Behavior:** Falsify the data a victim process gets back from a `read()`, return
attacker-chosen contents instead of what is on disk (hide a line in a file, fake a
config, etc.).

## Where it comes from (ebpfkit baseline)

| Rootkit program section | Flagged helper | What it does |
|-------------------------|----------------|--------------|
| `kprobe/fa_override_content_user` | `bpf_probe_write_user` (`BpfProbeWriteUser`) | overwrites the userspace buffer the victim passed to `read()` with falsified bytes |
| `kretprobe/__x64_sys_read` | `bpf_probe_write_user` + `bpf_override_return` | same, applied at read return / adjusts the return value |

Baseline evidence: `../../../archive/baseline-ebpfkit.md`, `main.o` has **11** programs
using `BpfProbeWriteUser`; the detector (`ebpfkit-monitor` static mode) **catches** it by
the presence of that helper call.

## The helper this variant must avoid

- **`bpf_probe_write_user`** (`BpfProbeWriteUser`), the single helper the analyst queries
  for this behavior. The detector matches on the `call` immediate holding this helper's ID;
  see `../../detectors/ebpfkit-monitor/DETECTION-NOTES.md`.

**Evasion goal:** reach the same effect (victim's `read()` returns falsified bytes)
*without emitting a `call` to `bpf_probe_write_user`*, so that
`ebpfkit-monitor prog --asset <variant>.o --helper BpfProbeWriteUser` prints nothing,
while the altered content is still delivered.
