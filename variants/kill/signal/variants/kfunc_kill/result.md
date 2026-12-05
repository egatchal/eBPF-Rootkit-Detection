# kfunc_kill — kill via a kfunc sibling (verifier/loader wall)

**Route attempted (kfunc substitution):** the read axis evades by swapping a watched helper for an
unwatched **kfunc** sibling. Try the same on the kill axis — reach the signal through a kernel
kfunc instead of `#109`/`#117` — so the object carries no watched helper id.

**Verdict: verifier-rejected (no such kfunc exists).**

- There is **no signal-sending kfunc** in this kernel's BTF (6.8.0-147-generic). Signal delivery
  from eBPF is exposed **only** as helpers `#109`/`#117`. The declared `bpf_send_signal_kfunc`
  does not resolve against kernel BTF, so the loader rejects the program at load (unknown
  func / kfunc id resolution failure).
- The object **compiles** — an `extern __ksym` is just a declaration — but **cannot load**. The
  wall is the finding.

**Category:** verifier-rejected. The kfunc swap that works for reads (many kfunc siblings expose
the same data) has no counterpart for kill: the kernel exposes no kill kfunc to swap to.

**Compile note:** relies on `__ksym` from `bpf/bpf_helpers.h` and an unresolved `extern` — expected
to compile; the rejection is at load, not compile.

Measured verdicts: `../../../../../results/full-corpus-scan.md`.
