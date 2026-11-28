# naive-helper-scan — the minimal helper-ID baseline (Stage-1 column)

A deliberately **unrefined** static helper-ID detector, kept as a contrast column so the
measurement can show what `static-helper-scan`'s refinements actually buy. See
`../LANDSCAPE.md` for how it fits the study.

## What it does

Flags a program iff it calls a helper in the ControlPlane / LF threat-model **core** set, matched
by raw id with **no refinements**:

- watched set: `{36 bpf_probe_write_user, 58 bpf_override_return, 109 bpf_send_signal, 112 bpf_probe_read_user}`
- **no** context/attach rules (does not flag `#4` in a uprobe, or `#113/#115` in a return probe)
- **no** sibling helpers (`#114`, `#148`, `#191`, `#147`)
- **no** kfunc reporting, no subprogram handling, no self-check

It shares `static-helper-scan`'s raw-byte call parser, so any verdict difference is due to the
**rules**, not the parser.

## Why it exists

`static-scan` is the *hardened* helper-ID detector (D2); `ebpfkit-monitor` watches an even
narrower set (`{36,58}`, D0). `naive-helper-scan` pins down the **minimal** end of the axis so the
coverage grid can attribute each catch to a specific refinement rather than to "helper-ID scanning"
in the abstract. It is **not** a contribution and **not** meant to be good — it is the strawman the
refinements improve on, made runnable and honest.

## Run

```sh
detectors/naive-helper-scan/demo.sh <path-to.bpf.o>
```

Docker only (reuses the `static-helper-scan` image for `llvm-objdump`). Exit: `0` nothing flagged,
`1` a core-set helper present, `2` tool/parse failure.
