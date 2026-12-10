# Extending the testbed, adding programs and detectors

This repo is a **measurement harness**: detectors (columns) × programs (rows), each cell a
caught/missed verdict. There are two kinds of extension:

- **Add a program**: a new row. Self-registering: drop the sample in the right place and the
  harness finds it by name. No script edits.
- **Add a detector**: a new column. Manual: the detector dispatch is hardcoded, so you wire it
  into two scripts and record how it decides.

Everything builds and runs in Docker (`clang -O2 -g -target bpf -c`); the VM detectors boot a
disposable KVM guest. See [`README.md`](README.md) for the measurement itself and
[`detectors/README.md`](detectors/README.md) for the detector landscape.

---

## 1. Add a program (a new row), turnkey

Pick the bucket by **what the program is for**. All three share one build/scan loop and are
resolved by `find`, so you never edit a script to add one.

| Program kind | Put it under | Collected as | Guide |
|---|---|---|---|
| **Malicious sample** (a real rootkit to test against) | `mal/<name>/` | MALICIOUS | [`mal/README.md`](mal/README.md) |
| **Benign false-positive probe** | `benign/<group>/<sub>/<case>/src/` | BENIGN | [`benign/README.md`](benign/README.md) |
| **Evasion variant** (a new route to a goal) | `variants/<baseline>/<subtype>/variants/` | (static scan) | [`variants/README.md`](variants/README.md) |

### Malicious sample

Drop either a prebuilt object or a single source file:

```
mal/<name>/<name>.bpf.o      # best for complex / CO-RE rootkits
mal/<name>/<name>.bpf.c      # auto-compiled in Docker; a .bpf.o wins if both exist
```

`isolated-vm/test-suite.sh` auto-collects everything here as a MALICIOUS target (one verdict per
program if a dir holds several). A `.bpf.c` that fails to compile is reported as `error`, never
silently skipped. Contents are **untrusted and gitignored**: never committed. The live load
(`--vm`) stays the gated, operator-run step.

### Benign probe

A benign case is a **legitimate** program that happens to use a watched helper or a D3-rule
construct. If a detector flags it, that is a false positive, the cost side of the measurement.
Layout (mirrors the malicious side, grouped by the rule/helper it exercises):

```
benign/<group>/<subgroup>/<case-name>/
├── src/<something>.bpf.c     # the program (built in Docker on first scan)
├── result.md                 # one line: what it legitimately does
└── README.md                 # optional: why it is benign
```

`<group>` is `watched-helpers/{override-return,write-user,read-user,send-signal,control}` or
`d3-levers/{program-type,output-channel,any-attach-kread,kfunc-capability}`. Cases are addressed
**by name** at any depth, so `./isolated-vm/test.sh static-scan <case-name>` just works.

### Evasion variant

A variant's home is its **objective**, not its technique. Add it under the subtype for the goal it
reaches:

```
variants/<baseline>/<subtype>/variants/<route>.bpf.c
```

Baselines: `read/ falsify/ hide-deny/ kill/`. Each subtype has a `base/` (the obvious,
caught positive control) and `variants/` (the different ways to reach the same objective). Keep
samples **static / source-only, in-envelope**: see [Scope](#scope) below.

### Build and scan any program

```sh
# build all samples (variants, benign, mal sources) in Docker, no host toolchain.
# This applies the benchmark compile contract every CO-RE sample needs:
#   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I isolated-vm/build
./isolated-vm/build/build-all.sh

# scan one object (D2 default; D3=1 for full hardening)
./detectors/static-helper-scan/demo.sh <obj>
D3=1 ./detectors/static-helper-scan/demo.sh <obj>

# run ONE detector against ONE program (benign case name, or any path to a .o)
./isolated-vm/test.sh static-scan <case-name-or-path.o>
```

After adding rows, regenerate the measurement tables in `results/` (see
[`README.md`](README.md) → *Reproduce the full measurement*) so the headline counts stay current.

---

## 2. Add a detector (a new column), manual

A detector is anything that takes one eBPF object and returns **caught / missed / error**. Adding
one is three steps: record *how it decides*, wire it into the dispatch, then add it to the suite.

### The detector contract

`isolated-vm/test.sh <detector> <target>` is the single front door. It resolves the target to an
absolute object path, runs the detector, and prints a final line:

```
VERDICT <detector> <target>: caught|missed|error (<detail>)
```

Your branch must set the shell variable **`verdict`** to one of `caught` / `missed` / `error`
(optionally `detail` for the parenthetical and `where` for the `DETAIL` pointer line). Semantics:

- **caught**: the detector flagged the program.
- **missed**: it ran to a verdict and did *not* flag it. (On a benign row, `caught` = false
  positive; on a malicious row, `caught` = detection.)
- **error**: it could not produce a verdict (build failed, object would not load, tool crashed).
  The suite counts errors separately, never as caught or missed.

Two execution shapes already exist to copy:

- **Docker / no VM** (fast; `static-scan`, `ebpfkit-monitor`): run a container on the object's
  directory, inspect stdout or exit code, set `verdict`.
- **VM** (`bpftool`, `tracee`, `loadtime`): call `"$here/demo.sh" "--$det" --obj "$obj"`, then
  parse the verdict file it writes at `"$here/.cache/$det-out/out/$det-verdict.txt"`.

### Step 1, record how it decides

Create `detectors/<name>/` with a `DETECTION-NOTES.md`: which helpers/constructs it flags and the
exact rule that triggers a detection. This is the baseline the evasion variants are measured
against, the note is the scientific artifact, the wiring is just plumbing. Add a one-line entry to
[`detectors/README.md`](detectors/README.md) (and move it out of
[`detectors/CANDIDATES.md`](detectors/CANDIDATES.md) if it was a candidate).

### Step 2, wire it into `isolated-vm/test.sh`

Three edits, all keyed on the detector name:

1. **Accept the name** in the two `case "$det" in … ) ;; *) usage` validation lines and the
   `usage()` string.
2. **Add a dispatch branch** in the main `case "$det" in … esac` that runs the detector and sets
   `verdict` (+ optional `detail`, `where`). Model it on the `static-scan` branch (exit-code based)
   or the `bpftool|tracee|loadtime` branch (verdict-file based):

   ```sh
   my-detector)
     out="$(... run the detector on "$obj" ...)"; r=$?
     echo "$out"; where="output above (detectors/my-detector/)"
     case $r in
       0) verdict=missed ;;
       1) verdict=caught; detail="flagged helper" ;;
       *) verdict=error;  detail="detector exit $r" ;;
     esac ;;
   ```

3. If it is a VM detector, make sure `isolated-vm/demo.sh` knows the `--my-detector` flag and writes
   the verdict file the branch reads.

### Step 3, add it to the suite

In `isolated-vm/test-suite.sh`, add the name to the default `dets=(static-scan ebpfkit-monitor)`
list if it is Docker-only/fast, or to the `--vm` branch (`dets+=(bpftool tracee loadtime)`) if it
needs the guest. The suite then runs it across every benign case and every `mal/` sample and folds
it into the per-detector totals automatically.

### Verify

```sh
./isolated-vm/test.sh my-detector <a-known-caught-case>   # expect: caught
./isolated-vm/test.sh my-detector proc-metrics            # clean control; expect: missed
./isolated-vm/test-suite.sh --detector my-detector        # full benign + mal sweep
```

A detector that cannot verdict a source-only sample should return **error** (⊘ in the matrix),
that itself is a finding, not a bug (bpftool/tracee can't verdict un-loadable source).

---

## Scope

This is authorized academic defensive research in an isolated environment. New samples stay within
the established behavior envelope (observe user-origin data that transits a kernel structure;
falsify a read; deny / kill / hide) and are **static / source-only**, with struct offsets elided,
the call *sequence* is the artifact, not working exploit code. Do **not** add samples that reach
new asset classes (secrets, live network/TLS traffic) or that constitute new offensive capability.
See [`README.md`](README.md) → *Ethics & Scope*.
