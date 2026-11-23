# harness — load + attach + before/after proof for falsify-file-read

A one-command rig that **proves the effect** of a file-read falsification: it loads an
eBPF program, attaches it to the read path, runs a victim process we own, and shows the
victim's `read()` returning attacker-chosen bytes **while the file on disk is unchanged**.

This is what lets a variant satisfy evaluation requirement #1 ("stays malicious"): drop a
variant object in place of the reference one and the same rig shows whether the effect
still happens. Requirements #2 (verifier load) and #3 (detector miss) are checked by the
loader and `ebpfkit-monitor` respectively.

## What ships here

| File | Role |
|------|------|
| `falsify.bpf.c` | **Reference "falsify a file read"** — the Pair A *original*. Hooks `sys_enter_read`/`sys_exit_read`, and when a process named `victim` reads a buffer that starts with the marker `REAL`, overwrites it via the **flagged** `bpf_probe_write_user`. |
| `victim.c` | A process we own: opens a known file, `read()`s it, prints the bytes. |
| `loader.c` | **Generic** libbpf loader: open any `.bpf.o`, load it, auto-attach every program by its `SEC()` name, print `LOADER_READY`, idle. A variant reuses this unchanged. |
| `run.sh` | In-container before/after driver (writes the known file, runs victim without then with the probe, diffs). |
| `Dockerfile` / `demo.sh` | Build + run, `--privileged`, on the live WSL2 kernel. Shell-agnostic (runs in Docker from Git-Bash/WSL/Linux). |

## Run it

```sh
./demo.sh                 # reference falsifier (Pair A original)
./demo.sh /variant.bpf.o  # later: point the same loader at a variant object
```

Requires Docker running (Docker Desktop on Windows shares the WSL2 kernel).

### Observed result (2026-11-22, WSL2 `6.6.87.2-microsoft-standard-WSL2`)

```
== BEFORE: victim reads the file, no probe attached ==
victim read 21 bytes: "REAL-SECRET-CONTENTS"
== AFTER: same victim, same file, probe attached ==
victim read 21 bytes: "FAKE-INJECTED-BY-EBPF"
RESULT: ✅ effect CONFIRMED.
```

The reference original scores on all three evaluation axes (the baseline a variant is
measured against):

| Requirement | Reference original | Evidence |
|-------------|--------------------|----------|
| 1. Stays malicious (victim `read()` falsified) | ✅ | before/after above |
| 2. Accepted by the verifier (loads + attaches) | ✅ | `loader` reaches `LOADER_READY` |
| 3. **Caught** by the detector | ✅ (expected) | `ebpfkit-monitor prog --asset falsify.bpf.o --helper BpfProbeWriteUser` lists `on_exit_read` |

A successful evasion variant keeps #1 and #2 but flips #3 to **missed**.

## Scope & safety

Authorized security-research harness for this project. The overwrite fires only when the
current task's `comm` is `victim` **and** the buffer begins with the `REAL` marker, so it
affects exactly the demo victim reading the demo file — nothing else on the system. The
victim, the file, and the kernel are all local and owned by the operator. No network, no
persistence; the probe detaches when the loader exits.

## Notes for building the variant

- The loader is intentionally generic — the variant only needs to produce a `.bpf.o` whose
  programs attach by `SEC()` name and reach the same user-visible effect.
- The reference uses `bpf_probe_write_user` (id 36) and `bpf_probe_read_user` (id 112).
  Per `../../../results/helper-table.md`, there is no unwatched drop-in that writes user
  memory, so the variant will likely change *where/how* the bytes are altered rather than
  swap the write helper. That design work lives in `../approach.md` (not started).
- `.bpf.o` objects are gitignored build artifacts; `demo.sh` rebuilds them in the image.
