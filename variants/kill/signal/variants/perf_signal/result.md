# perf_signal — kill via #109 from a different program type (perf_event)

**Route attempted (R1 substitution by program type):** keep `bpf_send_signal` (#109) but move it
from a syscall tracepoint to a `perf_event` program (the helper's original home), hoping a
detector keyed on the attach point rather than the helper misses it.

**Verdict: still uses the watched helper.**

- The detector keys on the **helper id** (#109), not on the program type or section. The call
  immediate `#109` is still in the object, so the static scan flags it at D2 exactly as the base
  fixture does.
- There is no context from which #109 becomes invisible, because the watchlist is helper-keyed,
  not progtype-keyed.

**Category:** still uses watched helper (#109). Contrast `hide-deny`'s `deny_fmod_ret` / `lsm_deny`,
which escape a watched-helper verdict only because they call **no helper** and rely on a return
value — a route the kill goal does not have.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
