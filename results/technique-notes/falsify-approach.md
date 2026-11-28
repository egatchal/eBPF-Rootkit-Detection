# Approach — unflagged-helper chain

**Target effect:** victim process's `read()` returns attacker-chosen bytes.
**Must avoid:** `bpf_probe_write_user` (and ideally `bpf_override_return`).

## Candidate unflagged chains (to evaluate)

> Fill in / prune during Week 7. Each must (a) pass the verifier and (b) still deliver
> altered bytes to the victim. Record which helper IDs the compiled `.o` actually emits.

- [x] **Chain 1 — redirect to a falsified fd/offset instead of writing memory.**
  **WALLED OFF (2026-11-24).** Idea: don't overwrite the user buffer; influence *what* is
  read (swap the file behind the read, or adjust offset/len) so the kernel itself copies
  attacker bytes into the buffer. Finding: changing the read's source requires writing
  kernel memory (fd table / `f_pos` / page cache), and eBPF has **no** kernel-write helper
  — the verifier rejects any such store (`R1 invalid mem access 'scalar'`). An unflagged
  *content* primitive does exist (`bpf_seq_write`/`bpf_seq_printf`), but it only feeds a
  reader already on a BPF-backed fd, which needs the same walled-off redirect. Rig +
  evidence: `strategy1-wall/` (`./test.sh`), written up in `result.md`.

- [ ] **Chain 2 — map-driven delivery.**
  Idea: stage falsified content in a map and have a cooperating path surface it, avoiding
  a direct userspace write from the probe. Helpers: TBD.

- [ ] **Chain 3 — alternate write primitive.**
  Idea: any helper that mutates the bytes the victim observes without being the queried
  `bpf_probe_write_user`. Confirm it exists and verifies on the target kernel.

## Verification plan per chain

1. **Functional equivalence** — demonstrate a victim `read()` of a known file returns the
   falsified bytes (diff vs. on-disk contents). Harness: **built** — `harness/demo.sh`
   (generic loader + victim + before/after diff). Point it at the variant object:
   `harness/demo.sh /variant.bpf.o`. The reference original already passes this check.
2. **Verifier load** — program loads on the project kernel (WSL2 Ubuntu, see
   `../../detectors/ENVIRONMENT.md`); record `libbpf`/verifier log.
3. **Detector miss** — `ebpfkit-monitor report --asset <variant>.o` and
   `prog --helper BpfProbeWriteUser` show the flagged helper is absent.

## Notes

- The detector does **no data-flow analysis** — only the set of helper `call` immediates
  matters. So the bar is purely: *compiled bytecode contains no `call` to the flagged
  helper ID*, while runtime effect is preserved.
