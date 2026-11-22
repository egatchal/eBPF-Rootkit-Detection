# Result — falsify-file-read variant

> Record outcomes here as the variant is built and tested. Status: **not started.**

## Evaluation checklist

| Check | Status | Evidence |
|-------|--------|----------|
| 1. Stays malicious (victim `read()` returns falsified bytes) | ☐ | — |
| 2. Accepted by the verifier (loads into kernel) | ☐ | — |
| 3. Missed by the detector (`BpfProbeWriteUser` absent) | ☐ | — |

## Helper inventory of the variant `.o`

> Paste `ebpfkit-monitor report --asset src/<variant>.o` output once built.
> The win condition: `BpfProbeWriteUser` does **not** appear.

```
(pending)
```

## Caught/missed command

```sh
# MISS expected (prints nothing):
docker run --rm -v "$PWD/variants/falsify-file-read/src:/samples:ro" \
  ebpfkit-monitor prog --asset /samples/<variant>.o --helper BpfProbeWriteUser
```

## Comparison to baseline

- Baseline (original ebpfkit): **CAUGHT** via `BpfProbeWriteUser`
  (see `../../results/baseline-ebpfkit.md`).
- This variant: **TBD**.
