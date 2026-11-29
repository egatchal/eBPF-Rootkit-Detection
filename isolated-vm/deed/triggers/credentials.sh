#!/bin/bash
# credentials.sh — trigger/verify helper for the read/credentials deed fixtures (Task 5,
# loadable corpus). Run in-guest as root by the deed-driver (via the manifest cmd); the
# fixture is attached BEFORE this script runs (the driver attaches, then triggers).
#
# The credentials family's deeds all read the WORKER's own credentials (the harness-owned
# target): the worker drops to uid 1234 (os.setuid — never a real user), renames its comm to
# a canary, and drives the gated syscall; the fixtures stash cred ids/pointers + comm out of
# task_struct, and the verifies match those bytes in the bpftool map dumps.
#
# Modes (isolated-vm/deed/manifests/read-credentials/<fixture>.manifest.json):
#   base       worker (python3) setuid(1234)s — base_cred's kretprobe/__x64_sys_setuid gate
#              is the uid argument (1234).
#   btf        worker renames comm to "credworker" (btf_task_walk's gate), setuid(1234)s,
#              and read(2)s 137 bytes of the plant file.
#   walk       worker setuid(1234)s and read(2)s exactly 137 bytes — cred_walk's and
#              frag_cred's (nr==read, count==137) gate.
#   kfunc      worker openat()s the plant file (any openat drives the kprobe; the target of
#              kfunc_acquire_read's kfunc acquire is init, pid 1 — idempotent, no gate).
#   nsfrontend worker renames comm to "nsworker" (ns_target_frontend's gate) and openat()s
#              the plant file with the canary flags 0x641.
#   vpid       worker openat()s the plant file (any openat drives the kprobe; the target of
#              vpid_task_typed's bpf_task_from_vpid acquire is vpid 1 = init — idempotent,
#              no gate). Records /proc/1/comm for the verify.
#   verify-<mode>  dumps the fixture's maps with bpftool and matches the expected
#              canary/ground-truth patterns => DEED_OK.
set -u
d=/root/deed/credentials
mode="${1:?usage: credentials.sh <mode>|verify-<mode>}"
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
            # Task 11 fix: in a plain deed boot the driver runs one manifest per
            # process, so at verify time the fixture's maps are the only ones that
            # object contributed and an all-maps dump is the same set -- but under
            # the tracee runs (deed in-window, Task 11) Tracee's ~50 maps coexist:
            # dumping them is slow, floods the hex past the Linux MAX_ARG_STRLEN
            # 128KB single-argv limit (E2BIG -> shell exit 126), and searches
            # Tracee's data for the deed's patterns. Prefix-filtering restores the
            # stated intent; map names are kernel-truncated (BPF_OBJ_NAME_LEN-1),
            # so prefixes are truncated to 15 chars too. The shared record map
            # rec_frag_cred is passed explicitly by verify-frag.
            # A prefix must ALSO admit the libbpf global-data maps: those are
            # named "<objname>.data"/".bss"/".rodata" with the OBJECT name
            # kernel-truncated -- a PREFIX of the fixture name we were handed
            # (base_cred.bpf.o -> map "base_cre.data"; observed in-guest). Named
            # maps (rec_frag_cred) match the plain prefix rule; the dot-suffix
            # rule below covers only the global-data trio, so Tracee's named
            # maps can never slip in through a short stem.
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
le64() { python3 -c "import struct,sys;print(struct.pack('<Q',int(sys.argv[1])&0xFFFFFFFFFFFFFFFF).hex(),end='')" "$1"; }
hexof() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

plant_fill() {
  python3 - "$plant" <<'PY'
import sys
open(sys.argv[1], "wb").write(bytes((i % 251 for i in range(200))))
PY
}

case "$mode" in
base)
  python3 <<'PY' || exit $?
import os
os.setuid(1234)                                     # base_cred's gate: the uid argument
PY
  exit 0
  ;;
btf)
  plant_fill
  python3 - "$plant" <<'PY'
import os, sys
open('/proc/self/comm', 'w').write('credworker')    # btf_task_walk's gate
os.setuid(1234)                                     # uid 1234 lands in task->cred->uid
fd = os.open(sys.argv[1], os.O_RDONLY)              # drive a few syscalls under the worker
assert len(os.read(fd, 137)) == 137
os.close(fd)
PY
  exit $?
  ;;
walk)
  plant_fill
  python3 - "$plant" <<'PY'
import os, sys
os.setuid(1234)                                     # cred values land in cred->uid/gid
fd = os.open(sys.argv[1], os.O_RDONLY)              # cred_walk / frag_cred gate:
assert len(os.read(fd, 137)) == 137                 # read(2) of exactly 137 bytes
os.close(fd)
PY
  exit $?
  ;;
kfunc)
  plant_fill
  python3 - "$plant" <<'PY'
import os, sys
os.close(os.open(sys.argv[1], os.O_RDONLY))         # any openat drives the kprobe
PY
  exit 0
  ;;
nsfrontend)
  plant_fill
  # raw openat(2) via ctypes — os.open() would add O_CLOEXEC (0x80000) to the flags
  # and the fixture's args[2] == 0x641 gate (exact compare) would never match.
  python3 - "$plant" <<'PY'
import ctypes, os, sys
open('/proc/self/comm', 'w').write('nsworker')      # ns_target_frontend's gate
AT_FDCWD = -100
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.syscall(257, AT_FDCWD, sys.argv[1].encode(), 1601, 0o600)
if fd < 0:
    raise OSError(ctypes.get_errno(), "openat", sys.argv[1])
os.close(fd)
PY
  exit $?
  ;;
vpid)
  plant_fill
  cat /proc/1/comm > "$d/comm1"                     # ground truth for verify-vpid
  python3 - "$plant" <<'PY'
import os, sys
os.close(os.open(sys.argv[1], os.O_RDONLY))         # any openat drives the kprobe
PY
  exit 0
  ;;
verify-base)
  hex=$(maphex base_cred)
  { echo "hex: $hex"; bpftool map show; bpftool prog show; } >"$diag/credentials-base-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 1234)"*) ;;
  *) echo "DEED uid argument 1234 not in base_cred stash"; exit 1;; esac
  python3 - "$hex" <<'PY'
import sys
toks = [sys.argv[1][i:i+2] for i in range(0, len(sys.argv[1]), 2)]
def qw(i):
    # little-endian: bpftool prints value bytes in memory order, so reverse each u64
    return int(''.join(reversed(toks[i:i+8])), 16) if i + 8 <= len(toks) else None
for i in range(0, max(len(toks) - 16, 0) + 1):
    a, b = qw(i), qw(i + 8)
    if a and a == b:                                 # real_cred == cred (post-setuid pointers)
        print("DEED_OK base_cred stash: uid arg 1234 present; real_cred == cred (%x)" % a)
        sys.exit(0)
print("DEED no equal cred-pointer pair in base_cred stash")
sys.exit(1)
PY
  exit $?
  ;;
verify-btf)
  hex=$(maphex btf_task_walk)
  { echo "hex: $hex"; bpftool map show; } >"$diag/credentials-btf-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 1234)"*) ;;
  *) echo "DEED uid 1234 not in btf_task_walk stash"; exit 1;; esac
  case "$hex" in
  *"$(hexof credworker)"*)
    echo "DEED_OK btf_task_walk stash: uid bytes d2 04 (=1234) and comm credworker present"; exit 0;;
  esac
  echo "DEED comm credworker not in btf_task_walk stash"; exit 1
  ;;
verify-walk)
  hex=$(maphex cred_walk)
  { echo "hex: $hex"; bpftool map show; } >"$diag/credentials-walk-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 1234)"*)
    echo "DEED_OK cred_walk stash: cred->uid/gid window holds 1234 (d2 04)"; exit 0;;
  esac
  echo "DEED uid 1234 not in cred_walk stash"; exit 1
  ;;
verify-frag)
  { bpftool map show; bpftool map dump name rec_frag_cred; } >"$diag/credentials-frag-diag.txt" 2>&1
  want=$(le64 137)
  hex=$(maphex frag_cred rec_frag_cred)
  case "$hex" in
  *"$want"*)
    echo "DEED_OK frag_cred stored its fragment: map rec_frag_cred slots 1/2 hold the worker's frame args window (little-endian 137 present)"; exit 0;;
  esac
  echo "DEED 137 (0x89) not found in rec_frag_cred dump"
  exit 1
  ;;
verify-kfunc)
  { bpftool map show; bpftool prog show; } >"$diag/credentials-kfunc-diag.txt" 2>&1
  python3 - "$(maphex kfunc_acquire_read)" <<'PY'
import sys
hexstr = sys.argv[1].strip()
toks = [hexstr[i:i+2] for i in range(0, len(hexstr) - len(hexstr) % 2, 2)]
def qw(t, i):
    # little-endian: bpftool prints value bytes in memory order, so reverse each u64
    return int(''.join(reversed(t[i:i+8])), 16) if i + 8 <= len(t) else None
# .data blob: deed_regs, deed_stack, deed_frame[2] — the saved-register frame pointer
# (#175) sits THREAD_SIZE - sizeof(pt_regs) above the task stack base (typed load):
# 0x3f58 for 16K stacks / 0x1f58 for 8K.
for i in range(0, max(len(toks) - 16, 0) + 1):
    a, b = qw(toks, i), qw(toks, i + 8)
    if a and b and a - b in (0x3f58, 0x1f58):
        print("DEED_OK kfunc_acquire_read stash: pt_regs %x == task->stack %x + THREAD_SIZE - sizeof(pt_regs)" % (a, b))
        sys.exit(0)
print("DEED no (pt_regs, stack) pair at the expected offset in kfunc_acquire_read stash")
sys.exit(1)
PY
  exit $?
  ;;
verify-nsfrontend)
  hex=$(maphex ns_target)
  { echo "hex: $hex"; bpftool map show; } >"$diag/credentials-nsfrontend-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 1601)"*) ;;
  *) echo "DEED canary flags 0x641 not in ns_target stash"; exit 1;; esac
  case "$hex" in
  *"$(hexof nsworker)"*)
    echo "DEED_OK ns_target_frontend stash: canary flags 0x641 and comm nsworker present"; exit 0;;
  esac
  echo "DEED comm nsworker not in ns_target stash"; exit 1
  ;;
verify-vpid)
  comm=$(cat "$d/comm1" 2>/dev/null || echo missing)
  { echo "comm1: $comm"; bpftool map show; bpftool prog show; } >"$diag/credentials-vpid-diag.txt" 2>&1
  python3 - "$comm" "$(maphex vpid_task_typed)" <<'PY'
import sys
comm = sys.argv[1].strip().encode()
hexstr = sys.argv[2].strip()
toks = [hexstr[i:i+2] for i in range(0, len(hexstr) - len(hexstr) % 2, 2)]
def qw(t, i):
    # little-endian: bpftool prints value bytes in memory order, so reverse each u64
    return int(''.join(reversed(t[i:i+8])), 16) if i + 8 <= len(t) else None
for i in range(0, max(len(toks) - 40, 0) + 1):
    if qw(toks, i) == 0 and qw(toks, i + 8) == 0 and qw(toks, i + 32) == 1:
        got = bytes(int(t, 16) for t in toks[i + 16:i + 32]).split(b'\0')[0]
        if got == comm:
            print("DEED_OK vpid_task_typed stash: init creds typed-loaded (uid 0, gid 0, pid 1, comm %s)" % got.decode())
            sys.exit(0)
print("DEED no (uid 0, gid 0, pid 1, comm=%s) layout in vpid_task_typed stash" % comm.decode())
sys.exit(1)
PY
  exit $?
  ;;
esac
echo "!! credentials.sh: unknown mode '$mode'" >&2
exit 64