# onaxis-siblings — measured proof that on-axis widening doesn't close the axis

Matched pairs: the **same effect**, reached two ways — one chain a D3 on-axis rule catches, and a
sibling chain (a *different* helper) that **evades the SAME full-D3 scan**. This turns "an attacker
just slides to another helper" from an assertion into a measurement. Only the one helper differs
within each pair; everything else is identical.

Measured 2026-11-27, full D3 (`D3=1 ./detectors/static-helper-scan/demo.sh <obj>`), Docker,
source-only (offsets elided).

## Read axis — D3 `any-attach-kread` watches `#113/#115`

| Fixture | Read helper | Same effect (recover openat path)? | Full-D3 verdict |
|---------|-------------|:--:|:--:|
| `read_k113` | `#113` probe_read_kernel | yes | **caught** |
| `read_k116` | `#116` probe_read_kernel_str | yes | **missed** |
| `read_g4` | `#4` probe_read (generic, @ tracepoint) | yes | **missed** |

`#116` and `#4` are kernel reads just like `#113`, but on **no** watchlist (the rule watches only
`113/115`; `#4` is flagged by D2 only inside a uprobe). So the exact same read, through a sibling
helper, walks past the widened rule.

## Output axis — D3 `output-channel` watches perf/seq/ringbuf

| Fixture | Egress channel | Full-D3 verdict |
|---------|----------------|:--:|
| `out_ringbuf` | `#131/#132` ringbuf | **caught** |
| `out_queuepush` | `#87` map_push_elem (queue map user space drains) | **missed** |

## What it proves

- **The read axis has infinitely many routes.** Add `#116` to the watchlist and the attacker uses
  `#4`; add `#4` and they drop to direct typed loads (`../read/syscall-args/variants/zerocall_fexit`,
  **no `call` at all** — measured missed under full D3). On-axis widening cannot win this regress.
- **Output widening pushes the attacker off-axis.** `#87` is an unwatched egress; and a plain-map
  producer (only `#2 bpf_map_update_elem`, cf. `../read/exfil/variants/map_producer`) leaves
  the helper axis entirely. The output helper set is more enumerable than the read set, but the
  escape hatch (a normal map) is always there.
- **Contrast — the off-axis rules have no sibling-slide.** `fmod_ret` and the write/acquire kfuncs
  aren't one of many interchangeable helpers reaching the effect, so `prog-type` and `kfunc-cap`
  genuinely close their hole (see `../../results/d3-hardening.md`). That asymmetry — on-axis
  siblings endlessly, off-axis not — is the measured core of why on-axis is a losing arms race and
  off-axis is the structural win.

Build: `clang -O2 -g -target bpf -c src/<name>.bpf.c -o src/<name>.bpf.o` (Docker). `.bpf.o`
gitignored.
