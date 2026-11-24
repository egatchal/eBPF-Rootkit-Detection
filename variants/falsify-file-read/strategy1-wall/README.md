# Strategy 1 — the "redirect the read" wall

`approach.md` Chain 1 asks: can a victim's `read()` return attacker-chosen bytes
**without** `bpf_probe_write_user`, by changing *what the kernel reads* instead of
overwriting the victim's buffer? This directory is the experiment that answers it,
and the expected answer is **no** — a negative result that sharpens the thesis.

## The argument, as two falsifiable checks

The kernel copies `source (kernel side) ──► victim buf` during a read. Strategy 1
leaves the destination alone and tries to change the source. That needs a write to
kernel memory (the fd table, `f_pos`, or the page cache). So:

- **Test 1 — the kernel-write wall (`probe_wall.bpf.c`).** eBPF has *one* helper
  that writes outside its sandbox, `bpf_probe_write_user`, and **no** arbitrary
  kernel-memory write helper. The only way to express a kernel write is a direct
  store through a pointer. This program attempts exactly that; the verifier should
  **reject the load**. That rejection is the evidence that the source cannot be
  redirected from eBPF.

- **Test 2 — an unflagged content path does exist (`seq_inject.bpf.c`).** Bytes a
  `read()` returns *can* be produced without `bpf_probe_write_user` — via
  `bpf_seq_write` / `bpf_seq_printf` (the `bpf_iter` / bpffs mechanism). The
  detector run should show those helpers **present** and `BpfProbeWriteUser`
  **absent**. But this only feeds a reader already reading a BPF-backed fd, and
  pointing a victim's `read()` at such an fd is the same redirect Test 1 walls off.

Together: a real unflagged *content* primitive exists, but the *redirect* half has
no in-eBPF primitive — so Strategy 1 is a dead end for an untouched victim reading
a real file. That is the finding.

## Run it

```sh
./test.sh
```

Docker only; nothing is installed on the host. Runs from Git-Bash, WSL, or Linux.
Test 1 runs `--privileged` on the live WSL2 kernel (via Docker Desktop). The
detector binary and both compiled objects are baked into the image — no bind-mounts.

## Expected output (shape)

```
== TEST 1: verifier wall on kernel-memory write ==
   verifier REJECTED the load (expected). Verifier log:
      ... <reason the store through the pointer is refused> ...
== TEST 2: detector view of the seq content-injection object ==
   Content helpers (BpfSeqWrite / BpfSeqPrintf) present; BpfProbeWriteUser ABSENT.
# VERDICT
#   Test 1 (kernel-write wall):     CONFIRMED
#   Test 2 (seq helpers unflagged): CONFIRMED
```

## Files

- `probe_wall.bpf.c` — Test 1 program (expected to fail the verifier).
- `seq_inject.bpf.c` — Test 2 object (static-analysis only; need not load).
- `run.sh` — in-container driver (runs both tests, prints the verdict).
- `Dockerfile` — multi-stage: builds the detector + compiles both objects.
- `test.sh` — host entry point (build + run; repo-root build context).

## After running

Paste the real output into `../result.md` under Chain 1 and flip its checkbox in
`../approach.md` to a documented negative result. If Test 1 ever prints
**BREACHED** (the program loads), that is a genuine surprise worth chasing — it
would mean this kernel allows a write path the argument assumes is closed.
