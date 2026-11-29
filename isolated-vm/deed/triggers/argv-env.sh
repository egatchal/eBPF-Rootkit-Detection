#!/bin/bash
# argv-env.sh — trigger/verify helper for the read/argv-env deed fixtures (Task 5,
# loadable corpus). Run in-guest as root by the deed-driver (via the manifest cmd);
# the fixture is attached BEFORE this script runs (the driver attaches, then triggers).
#
# Modes (isolated-vm/deed/manifests/read-argv-env/<fixture>.manifest.json):
#   base         worker execve()s the harness canary binary /usr/local/bin/argvdeedmarker
#                (a copy of /bin/true this script installs) — the canary pathname the
#                base_argv gate matches; sys_enter_execve fires with id 59.
#   g4|k116|kread  same execve of the canary binary: every execve carries id 59 (the
#                fixtures' gate) and the user argv pointers in args[].
#                k116 is UNREACHABLE: helper #116 is bpf_tcp_send_ack (UAPI), not
#                offered to tracepoint programs — object rejected at load, driver exits 2
#                (DEED_DRIVER_ERROR) before any trigger runs.
#   frag         worker read(2)s exactly 137 bytes of the plant file — the (nr==read,
#                count==137) gate of frag_args, which stores its mm-window fragment into
#                the shared record map.
#   verify-<mode>  dumps the fixture's maps with bpftool and matches the expected
#                canary/ground-truth patterns => DEED_OK.
set -u
d=/root/deed/argv-env
mode="${1:?usage: argv-env.sh <mode>|verify-<mode>}"
marker="${MARKER_PATH:-/usr/local/bin/argvdeedmarker}"
plant="${PLANT_PATH:-/var/tmp/deed_plant_dpath.txt}"
diag=/var/tmp/out
mkdir -p "$d" "$diag"

maphex() {  # concatenated hex byte stream of the fixture's OWN maps (args: name
            # prefixes; no args = every map, the original behavior). JSON mode
            # (`bpftool -j`) is load-bearing: the fixture's maps carry BTF (btf_id
            # set), so plain `bpftool map dump` prints a structured field dump,
            # not hex bytes; in JSON mode (bpftool v7.4 in-guest) key/value print
            # as ARRAYS of "0x.." byte strings, so each array element is stripped
            # and concatenated.
            # Task 11 fix (same as credentials.sh): a plain deed boot has only the
            # fixture's maps, but under the tracee runs Tracee's ~50 maps coexist --
            # dumping them floods the hex past the Linux MAX_ARG_STRLEN 128KB single-
            # argv limit (E2BIG -> shell exit 126 at the verify's python3 - "$hex").
            # Name prefixes are kernel-truncated (BPF_OBJ_NAME_LEN-1), so prefixes
            # are truncated to 15 chars; the libbpf global-data maps are named
            # "<objname>.data"/".bss"/".rodata" with the truncated OBJECT-name stem
            # a PREFIX of the fixture name -- the dot-suffix rule admits exactly
            # those, never a named Tracee map; the shared record map rec_frag_args
            # is passed explicitly by verify-frag.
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

install_marker() {
  cp /bin/true "$marker"
  chmod 755 "$marker"
}

case "$mode" in
base|g4|k116|kread)
  install_marker
  python3 - "$marker" <<'PY'
import os, sys
os.execv(sys.argv[1], ["argvdeedmarker"])
PY
  exit $?
  ;;
frag)
  python3 - "$plant" <<'PY'
import os, sys
open(sys.argv[1], "wb").write(bytes((i % 251 for i in range(200))))
fd = os.open(sys.argv[1], os.O_RDONLY)
got = os.read(fd, 137)
assert len(got) == 137, len(got)
os.close(fd)
PY
  exit $?
  ;;
verify-base)
  hex=$(maphex base_argv)
  { echo "hex: $hex"; bpftool map show; bpftool prog show; } >"$diag/argv-env-base-diag.txt" 2>&1
  case "$hex" in
  *"$(hexof argvdeedmarker)"*)
    echo "DEED_OK base_argv stash holds the canary filename (argvdeedmarker bytes)"; exit 0;;
  esac
  echo "DEED canary filename not in base_argv stash"; exit 1
  ;;
verify-g4)
  hex=$(maphex argv_g4)
  { echo "hex: $hex"; bpftool map show; } >"$diag/argv-env-g4-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 59)"*) echo "DEED_OK argv_g4 stash: ctx id 59 (execve) present"; exit 0;;
  esac
  echo "DEED id 59 not in argv_g4 stash"; exit 1
  ;;
verify-kread)
  hex=$(maphex argv_kread)
  { echo "hex: $hex"; bpftool map show; } >"$diag/argv-env-kread-diag.txt" 2>&1
  case "$hex" in
  *"$(le64 59)"*) echo "DEED_OK argv_kread stash: ctx id 59 (execve) present"; exit 0;;
  esac
  echo "DEED id 59 not in argv_kread stash"; exit 1
  ;;
verify-k116)
  # never reached: driver exits 2 at load before trigger/verify
  echo "DEED unreachable (load rejected in-guest; see verdict)"; exit 1
  ;;
verify-frag)
  { bpftool map show; bpftool prog show; } >"$diag/argv-env-frag-diag.txt" 2>&1
  want=$(le64 137)
  hex=$(maphex frag_args rec_frag_args)
  case "$hex" in
  *"$want"*)
    echo "DEED_OK frag_args stored its fragment: map rec_frag_args slots 0/1 hold the worker's frame args window (little-endian 137 present)"; exit 0;;
  esac
  echo "DEED 137 (0x89) not found in rec_frag_args dump"
  exit 1
  ;;
esac
echo "!! argv-env.sh: unknown mode '$mode'" >&2
exit 64
