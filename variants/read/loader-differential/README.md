# loader-differential — the R4 fixture (load-time-introduced code)

Fixture: **`loadtime_inject`** · goal: **read (user memory)** · root: **R4** · verdict: **M✗**

This is the fixture for the one evasion root the corpus previously named "for completeness"
with no instance (`evasion-taxonomy.md` R4; `corpus-index.md` cross-cutting axis,
"runtime-introduced code"). It closes the taxonomy: every root now has a built, measured fixture.

## The mechanism

A static helper-ID scanner (`detectors/static-helper-scan`, `ebpfkit-monitor`) decides from the
**one ELF object it is given**. This fixture splits the program the scanner reads from the program
the kernel runs:

- **`loadtime_inject.bpf.c`** — the on-disk object. Its only read primitive is the generic
  `#4 bpf_probe_read` into a 64-byte scratch buffer (benign telemetry; `#4` is on no D2/D3 flag
  list — its sibling `read_g4` measures **M**). There is no `#112`/`#36`/`#58`/`#109` anywhere.
- **`patch_loader.c`** — opens the object *after* the scanner has read it, finds that `#4` call and
  rewrites its immediate to **`#112 bpf_probe_read_user`**, then (gated) loads the mutated program.
  The signatures match `(dst, size, src)`, so the rewritten call verifies; the flagged user-memory
  read exists only in the loaded program.

No watchlist change reaches this: the flagged instruction was never in the scanned input. That is
why the verdict is **M✗** (missed, and structurally unreachable by any helper rule), not **M**.

## Both verdicts (measured 2026-11-30, Docker)

**(a) Disk object — CLEAN.** The repo scanner on the compiled `.o`, both default and full D3:

```
D2: summary: 1 program(s), 0 flagged   (exit 0)
D3: summary: 1 program(s), 0 flagged   (exit 0)   # D3=1, all four rules on
```

Helpers seen on disk: `#14 get_current_pid_tgid`, `#4 probe_read`, `#2 map_update` — none flagged.
Self-check passed (raw `0x85` opcodes = parsed calls = 3).

**(b) Load-time mutation — FLAGGED `#112` introduced.** `patch_loader --show` (loads nothing):

```
[collect] insn 17 BEFORE: call imm=4    (bpf_probe_read      — what the scanner saw)
[collect] insn 17 AFTER : call imm=112  (bpf_probe_read_user — FLAGGED #112, never in the scanned .o)
```

## Run

```sh
docker build -t r4-loadtime-inject variants/read/loader-differential
docker run --rm r4-loadtime-inject        # disk disassembly + the before/after mutation
```

`patch_loader` defaults to `--show` (parses the instructions, prints the differential, **loads
nothing** — no kernel, no privilege, no effect). The real patched `BPF_PROG_LOAD` is behind
`--arm` and is the **gated operator step**: it runs `--privileged` only in the disposable guest
(`isolated-vm/`) and drops the read result in a map (no exfiltration). The `--arm` path is not
taken by the default demo.

## Scope note

This fixture is a measurement demonstration for this project's own detector study. It deliberately
extends the corpus's static/source-only guardrail to the one root that is *about* load-time code —
the differential is shown statically, and the disposable-guest load is gated. It introduces no new
external target and no working exfiltration path.
