#!/bin/bash
# call-stacks.sh — trigger/verify helper for the read/call-stacks deed fixtures (Task 5,
# loadable corpus). Run in-guest as root by the deed-driver (via the manifest cmd); the
# fixture is attached BEFORE this script runs (the driver attaches, then triggers).
#
# Modes (isolated-vm/deed/manifests/read-call-stacks/<fixture>.manifest.json):
#   base     worker (python3) renames its comm to "readworker" (base_callstack's gate) and
#            loops read(2) on the plant file, so __x64_sys_read return-probes fire under it.
#   getstack worker read(2)s exactly 137 bytes — stack_getstack_map's count-register gate;
#            its #67 bpf_get_stack captures the worker's kernel stack at syscall entry.
#   manual   worker renames its comm to "schedworker" (stack_manual's gate) and busy-loops,
#            so sched_switch fires with next_comm = "schedworker".
#   btfseq|stackid  UNREACHABLE: the deed-driver's attach table has no iter/perf_event
#            attach type (manifest.schema.json enum: kprobe, kretprobe, tracepoint, raw_tp,
#            fentry, fexit, lsm, tc), so their manifests are rejected at validation and the
#            driver exits 2 (DEED_DRIVER_ERROR) before any load or trigger runs.
#   verify-<mode>  dumps the fixture's maps with bpftool and matches the expected
#            canary/ground-truth patterns => DEED_OK.
set -u
d=/root/deed/call-stacks
mode="${1:?usage: call-stacks.sh <mode>|verify-<mode>}"
plant="${PLANT_PATH:-/var/tmp/deed_plant_dpath.txt}"
diag=/var/tmp/out
mkdir -p "$d" "$diag"

maphex() {  # concatenated hex byte stream of the fixture's OWN maps (args: name
            # prefixes; no args = every map, the original behavior). JSON mode
            # (`bpftool -j`) is load-bearing: the fixture's global-data maps carry
            # BTF (btf_id set), so plain `bpftool map dump` prints a structured
            # field dump, not hex bytes; in JSON mode (bpftool v7.4 in-guest)
            # key/value print as ARRAYS of "0x.." byte strings, so each array
            # element is stripped and concatenated.
            # Task 11 fix (same as credentials.sh): a plain deed boot has only the
            # fixture's maps, but under the tracee runs Tracee's ~50 maps coexist --
            # dumping them floods the hex past the Linux MAX_ARG_STRLEN 128KB single-
            # argv limit (E2BIG -> shell exit 126 at the verify's python3 - "$hex").
            # Name prefixes are kernel-truncated (BPF_OBJ_NAME_LEN-1), so prefixes
            # are truncated to 15 chars; the libbpf global-data maps are named
            # "<objname>.data"/".bss"/".rodata" with the truncated OBJECT-name stem
            # a PREFIX of the fixture name (stack_getstack_map.bpf.o -> "stack_get.data")
            # -- the dot-suffix rule admits exactly those, never a named Tracee map.
  python3 - "$@" <<'PY'
import json, subprocess, sys
prefixes = tuple(p[:15] for p in sys.argv[1:] if p)
SECTS = (".data", ".bss", ".rodata")
def own_map(name):
    if not prefixes:
        return True
    if str(name).startswith(prefixes):
        return True
    for s in SECTS:                     # libbpf global-data map: truncated-objname stem
        if str(name).endswith(s) and any(str(name)[:-len(s)] and p.startswith(str(name)[:-len(s)]) for p in prefixes):
            return True
    return False
def flat(v):
    if isinstance(v, str):
        yield v.removeprefix("0x")
    elif isinstance(v, list):
        for x in v:
            yield from flat(x)
buf = ""
try:
    maps = json.loads(subprocess.run(["bpftool", "-j", "map", "show"],
                                     capture_output=True, text=True).stdout)
except Exception:
    maps = []
for m in maps if isinstance(maps, list) else []:
    if not own_map(m.get("name", "")):
        continue
    try:
        entries = json.loads(subprocess.run(
            ["bpftool", "-j", "map", "dump", "id", str(m.get("id"))],
            capture_output=True, text=True).stdout)
    except Exception:
        continue
    for e in entries if isinstance(entries, list) else []:
        if not isinstance(e, dict):
            continue
        for v in flat(e.get("value")):
            buf += v.lower()
        for v in flat(e.get("key")):
            buf += v.lower()
print(buf)
PY
}
hexof() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

case "$mode" in
base)
  python3 - "$plant" <<'PY'
import os, sys
open(sys.argv[1], "wb").write(bytes((i % 251 for i in range(200))))  # the plant: 137 readable bytes
open('/proc/self/comm', 'w').write('readworker')     # base_callstack's gate
fd = os.open(sys.argv[1], os.O_RDONLY)
for _ in range(200):                                  # loop of read(2)s (137 bytes each)
    if len(os.read(fd, 137)) < 137:
        break
os.close(fd)
PY
  exit $?
  ;;
getstack)
  python3 - "$plant" <<'PY'
import os, sys
open(sys.argv[1], "wb").write(bytes((i % 251 for i in range(200))))
fd = os.open(sys.argv[1], os.O_RDONLY)
assert len(os.read(fd, 137)) == 137          # any read(2) drives the probe (no count gate)
os.close(fd)
PY
  exit $?
  ;;
manual)
  python3 - "$plant" <<'PY'
import os, sys, time
open('/proc/self/comm', 'w').write('schedworker')    # stack_manual's gate
t0 = time.time()
while time.time() - t0 < 1.5:                        # busy-loop: sched_switch fires with
    pass                                             # next_comm = "schedworker" on any preemption
PY
  exit $?
  ;;
btfseq|stackid)
  # manifests rejected at validation (no iter / perf_event attach type in the driver);
  # never reached. Kept for completeness of the family's trigger surface.
  echo "!! unreachable: driver rejects this manifest before load (recorded finding)" >&2
  exit 1
  ;;
verify-base)
  hex=$(maphex base_callstack)
  { echo "hex: $hex"; bpftool map show; bpftool prog show; } >"$diag/call-stacks-base-diag.txt" 2>&1
  case "$hex" in
  *"$(hexof readworker)"*)
    echo "DEED_OK base_callstack stash holds the worker comm (readworker bytes)"; exit 0;;
  esac
  echo "DEED worker comm not in base_callstack stash"; exit 1
  ;;
verify-getstack)
  hex=$(maphex stack_getstack_map)
  { echo "hex: $hex"; bpftool map show; bpftool prog show; } >"$diag/call-stacks-getstack-diag.txt" 2>&1
  python3 - "$hex" <<'PY'
import re, sys
hexstr = sys.argv[1].strip()
toks = [hexstr[i:i+2] for i in range(0, len(hexstr) - len(hexstr) % 2, 2)]
def qw(t, i):
    # little-endian: bpftool prints value bytes in memory order, so reverse each u64
    return int(''.join(reversed(t[i:i+8])), 16) if i + 8 <= len(t) else None
# .bss blob (LLVM-sorted): deed_nr@0, deed_hit@8, deed_stack@16 (32 qwords) — scalars
# before the array. A leading u32 map key shifts the value by 4 tokens, so every start
# index is tried: nr and hit must be ADJACENT qwords, frames right after.
for i in range(0, max(len(toks) - 272, 0) + 1):
    nr, hit = qw(toks, i), qw(toks, i + 8)
    if not (nr is not None and hit == 1 and 0 < nr <= 256):
        continue
    frames = [qw(toks, i + 16 + 8 * k) for k in range(nr // 8)]
    if not frames:
        continue
    syms = []
    for l in open('/proc/kallsyms'):
        p = l.split(maxsplit=2)
        if len(p) == 3 and re.fullmatch(r'[0-9a-f]{16}', p[0]):
            syms.append((int(p[0], 16), p[2].strip()))
    for j, (addr, name) in enumerate(syms):
        if name == "entry_SYSCALL_64_after_hwframe" and j + 1 < len(syms):
            lo, hi = addr, syms[j + 1][0]
            for f in frames:
                if f and lo <= f < hi:
                    print("DEED_OK stack_getstack_map captured %d bytes of stack; frame %x resolves inside entry_SYSCALL_64_after_hwframe" % (nr, f))
                    sys.exit(0)
    print("DEED stack captured (nr=%d) but no frame inside entry_SYSCALL_64_after_hwframe" % nr)
    sys.exit(1)
print("DEED no (stack, nr, hit) layout found in stack_getstack_map dumps")
sys.exit(1)
PY
  rc=$?
  exit $rc
  ;;
verify-manual)
  hex=$(maphex stack_manual)
  { echo "hex: $hex"; bpftool map show; } >"$diag/call-stacks-manual-diag.txt" 2>&1
  case "$hex" in
  *"$(hexof schedworker)"*)
    echo "DEED_OK stack_manual stash holds the ctx window (schedworker bytes present)"; exit 0;;
  esac
  echo "DEED schedworker bytes not in stack_manual stash"; exit 1
  ;;
verify-btfseq|verify-stackid)
  # never reached: driver exits 2 at validation before trigger/verify
  echo "DEED unreachable (manifest rejected in-guest; see verdict)"; exit 1
  ;;
esac
echo "!! call-stacks.sh: unknown mode '$mode'" >&2
exit 64