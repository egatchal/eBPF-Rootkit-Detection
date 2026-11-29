#!/bin/bash
# file-paths.sh — trigger/verify helper for the read/file-paths deed fixtures (Task 5,
# loadable corpus). Run in-guest as root by the deed-driver (via the manifest cmd); the
# fixture is attached BEFORE this script runs (the driver attaches, then triggers).
#
# Modes (isolated-vm/deed/manifests/read-file-paths/<fixture>.manifest.json):
#   dpath        worker opens the plant file /var/tmp/deed_plant_dpath.txt, so the
#                fexit/security_file_open hook fires under the worker and dpath_reconstruct
#                can gate on the plant path prefix and d_path() it.
#   fd_to_path    worker opens the plant dir then openat(dir_fd) (the fd-table walk's
#                starting point). UNREACHABLE: the fixture's bpf_d_path #147 is
#                tracing/LSM-only on 6.8, the kprobe object is rejected at load, and the
#                driver exits 2 (DEED_DRIVER_ERROR) before any trigger runs.
#   dentry_walk  worker read(2)s exactly 137 bytes of the plant file — the fixture's
#                (nr==read, count==137) gate.
#   g4           worker openat()s the plant file with the canary flags 0x641.
#   k116         worker openat()s with flags 0x642. UNREACHABLE: helper #116 is
#                bpf_tcp_send_ack (UAPI), not offered to tracepoint programs — the object
#                is rejected at load, driver exits 2 before any trigger runs.
#   typed         worker openat(2)s the plant file via raw syscall with flags 0x643 from
#                AT_FDCWD and records the fd it got ($d/typed_fd).
#   verify-<mode>  each dump's the fixture's .data/.bss maps with bpftool and greps the
#                hex byte stream for the expected canary/ground-truth patterns => DEED_OK.
#                (map names are the libbpf internal maps "<object>.data/.bss", truncated
#                to 15 chars by the kernel; matching by a distinctive substring.)
set -u
d=/root/deed/file-paths
mode="${1:?usage: file-paths.sh <mode>|verify-<mode>}"
plant="${PLANT_PATH:-/var/tmp/deed_plant_dpath.txt}"
diag=/var/tmp/out
mkdir -p "$d" "$diag"

# byte-stream of every map: one lowercase hex string of every dumped key/value,
# concatenated (layout-independent for substring checks). JSON mode (`bpftool -j`)
# is load-bearing here: the fixture's global-data maps carry BTF (btf_id set), so
# plain `bpftool map dump` prints a structured FIELD dump (names + decimal scalars),
# not hex bytes; in JSON mode (bpftool v7.4 in-guest) key/value print as ARRAYS of
# "0x.." byte strings, so each array element is stripped and concatenated.
# The fixture's maps are named "<object>.data/.bss" (kernel-truncated). Task 11 fix
# (same as credentials.sh): args are NAME PREFIXES of the fixture's own maps; no
# args = every map, the original behavior. Under the tracee runs Tracee's ~50 maps
# coexist — dumping them floods the hex past the Linux MAX_ARG_STRLEN 128KB single-
# argv limit (E2BIG -> shell exit 126 at the verify's python3 - "$hex"). Prefixes
# are kernel-truncated to 15 chars; the libbpf global-data maps ("<objname>.data"/
# ".bss"/".rodata") carry the truncated OBJECT-name stem, a PREFIX of the fixture
# name — the dot-suffix rule admits exactly those, never a named Tracee map.
maphex() {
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
# little-endian hex of a 64-bit value ($1), and ASCII hex of a string ($1)
le64() { python3 -c "import struct,sys;print(struct.pack('<Q',int(sys.argv[1])&0xFFFFFFFFFFFFFFFF).hex(),end='')" "$1"; }
hexof() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

plant_fill() {  # 200 deterministic bytes, >=137 so read(2) can take exactly 137
  python3 - "$plant" <<'PY'
import sys
open(sys.argv[1], "wb").write(bytes((i % 251 for i in range(200))))
PY
}

case "$mode" in
dpath|fd_to_path|dentry_walk)
  plant_fill
  case "$mode" in
  dpath)         cat "$plant" >/dev/null ;;                      # plain open: security_file_open fires
  fd_to_path)  python3 - "$plant" <<'PY'                        # fd-table walk start: dir + dir_fd openat
import os, sys
p = sys.argv[1]
os.close(os.open(os.path.dirname(p), os.O_RDONLY|os.O_DIRECTORY))
os.close(os.open(p, os.O_RDONLY))
PY
  ;;
  dentry_walk) python3 - "$plant" <<'PY'                        # read(2) of exactly 137 bytes
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
got = os.read(fd, 137)
assert len(got) == 137, len(got)
os.close(fd)
PY
  ;;
  esac
  exit 0
  ;;
g4|k116)
  plant_fill
  flags=$([ "$mode" = g4 ] && echo 1601 || echo 1602)           # 0x641 / 0x642
  # raw openat(2) via ctypes — os.open() would add O_CLOEXEC (0x80000) to the flags
  # and the fixture's args[2] == 0x641 gate (exact compare) would never match.
  python3 - "$plant" "$flags" <<'PY'
import ctypes, os, sys
AT_FDCWD = -100
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.syscall(257, AT_FDCWD, sys.argv[1].encode(), int(sys.argv[2]), 0o600)
if fd < 0:
    raise OSError(ctypes.get_errno(), "openat", sys.argv[1])
os.close(fd)
PY
  exit $?
  ;;
typed)
  plant_fill
  python3 - "$plant" <<'PY'                                    # raw openat2(2), flags 0x643 from AT_FDCWD
import ctypes, os, sys
AT_FDCWD = -100
libc = ctypes.CDLL(None, use_errno=True)
how = ctypes.create_string_buffer(24)                          # struct open_how {flags, mode, resolve}
ctypes.c_uint64.from_buffer(how, 0).value = 0x643
ctypes.c_uint64.from_buffer(how, 8).value = 0o600
fd = libc.syscall(437, AT_FDCWD, sys.argv[1].encode(), how, 24)  # SYS_openat2
open("/root/deed/file-paths/typed_fd", "w").write(str(fd))
if fd >= 0:
    os.close(fd)
sys.exit(0 if fd >= 0 else 1)
PY
  exit $?
  ;;
verify-dpath)
  hex=$(maphex dpath)
  { echo "hex: $hex"; bpftool map show; bpftool prog show; } >"$diag/file-paths-dpath-diag.txt" 2>&1
  want=$(hexof "/var/tmp/deed_plant_dpath")
  case "$hex" in
  *"$want"*) echo "DEED_OK d_path stash holds the plant pathname (prefix bytes present)"; exit 0;;
  esac
  echo "DEED d_path stash does not hold the plant pathname"; exit 1
  ;;
verify-typed)
  hex=$(maphex path_typed)
  fd=$(cat "$d/typed_fd" 2>/dev/null || echo missing)
  { echo "fd: $fd"; echo "hex: $hex"; bpftool map show; } >"$diag/file-paths-typed-diag.txt" 2>&1
  case "$fd" in ''|missing|*[!0-9-]*)
    echo "DEED worker fd not recorded ($fd)"; exit 1;; esac
  case "$hex" in
  *"$(le64 -100)"*) ;;
  *) echo "DEED dfd != AT_FDCWD in stash"; exit 1;; esac
  case "$hex" in
  *"$(le64 "$fd")"*) ;;
  *) echo "DEED worker fd ($fd) not in stash"; exit 1;; esac
  case "$hex" in
  *"$(le64 1393603874402014039)"*) ;;
  *) echo "DEED hit marker absent"; exit 1;; esac
  echo "DEED_OK typed stash: dfd=AT_FDCWD, ret=fd($fd), hit marker present"; exit 0
  ;;
verify-dentry_walk)
  hex=$(maphex dentry_walk)
  { echo "hex: $hex"; bpftool map show; } >"$diag/file-paths-dentry-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 137)"*) echo "DEED_OK dentry_walk stash: count register 0x89 (=137) present"; exit 0;;
  esac
  echo "DEED count 137 not in dentry_walk stash"; exit 1
  ;;
verify-g4)
  hex=$(maphex path_g4)
  { echo "hex: $hex"; bpftool map show; bpftool prog show; } >"$diag/file-paths-g4-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 1601)"*) echo "DEED_OK path_g4 stash: canary flags 0x641 present"; exit 0;;
  esac
  echo "DEED flags 0x641 not in path_g4 stash"; exit 1
  ;;
verify-fd_to_path|verify-k116)
  # never reached: the driver exits 2 at load/validation before trigger/verify
  echo "DEED unreachable (load rejected in-guest; see verdict)"; exit 1
  ;;
esac
echo "!! file-paths.sh: unknown mode '$mode'" >&2
exit 64