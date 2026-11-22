# variants/

Functionally-equivalent rewrites of rootkit behaviors that use **only unflagged helpers**.

Each variant must satisfy all three evaluation requirements:

1. **Stays malicious** — performs the original effect (not merely compiles).
2. **Accepted by the verifier** — loads into the kernel.
3. **Missed by the detector** — the detector that caught the original now misses it.

## Layout (suggested)

```
variants/
├── <behavior>/              # e.g. hide-process, falsify-file-read
│   ├── src/                 # eBPF program source
│   ├── original-helper.md   # the flagged helper this replaces
│   ├── approach.md          # the unflagged-helper chain used instead
│   └── result.md            # equivalence / verifier load / detector outcome
```
