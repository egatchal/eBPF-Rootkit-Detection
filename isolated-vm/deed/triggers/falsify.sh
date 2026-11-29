#!/usr/bin/env bash
# falsify.sh — FALSIFY family deed worker + verify script (Task 7, loadable corpus).
#
# Runs IN-GUEST as root (deed-driver trigger/verify, cwd = the staged manifest
# directory /root/deed/manifests/falsify/, where the family's .bpf.o sit).
# Manifests call one subcommand per step; the manifest `env` map carries the
# canary/sentinel values and the worker's fixed buffer address.
#
# Deed shape (family-wide): `plant` writes the harness canary into the harness
# plant file; a worker read(2)s the plant file; the loaded fixture falsifies
# what the worker receives (helper #36 into the worker's buffer, or the
# fixture's channel/kfunc equivalent); a verify subcommand asserts the
# received bytes contain the forged sentinel and NOT the canary, printing
# DEED_OK. Everything the deed touches is harness-owned (plant file, the
# worker's own buffers, the fixture's own maps).
#
# Subcommands:
#   probe-env        diagnostics: python3, bpftool, probeable kallsyms symbols
#   plant            write the canary into the plant file
#   worker-victim    python worker sets comm "victim" (prctl PR_SET_NAME) and
#                    raw-read(2)s the plant file into its own buffer; capture
#                    what it received (base falsify; dynptr_slice worker leg)
#   worker-fixed     python worker mmaps FIXED_BUF_ADDR, raw read(2)s the plant
#                    file into that page, sleeps (nanosleep), captures the page
#                    (combo / falsify_payload / falsify_tailcall)
#   worker-channel   python worker raw-reads the plant file, then reads the
#                    fixture's BPF_F_MMAPABLE channel map back through mmap
#                    (falsify_mmap_channel)
#   plumb-tailcall   pin the dispatcher's prog-array, load the payload object
#                    with bpftool, insert the payload program fd into slot 0
#                    (falsify_tailcall)
#   drain-ringbuf    drain the dynptr fixture's ringbuf record (mmap protocol)
#                    (dynptr_slice_falsify observable)
#   verify-fake      RECEIVED contains the sentinel and NOT the canary -> DEED_OK
#   verify-zeroed    RECEIVED contains the falsified canary (first byte zeroed)
#                    and NOT the intact canary -> DEED_OK (dynptr_slice_falsify)
#   verify-stage     fixture's stage_map holds the sentinel and NOT the canary
#                    -> DEED_OK (write_dynptr_falsify channel)
#
# Diagnostics note: the deed driver captures (and discards) trigger/verify
# STDOUT and checks only the verify stdout for DEED_OK, so every worker/verify
# diagnostic line prints to STDERR (mirrored into the verdict's driver-stderr
# section, where in-guest debugging actually lands).
#
# python3 (Ubuntu 24.04 cloud image ships it) does the raw-syscall work the
# shell cannot: mmap at a fixed address, bpf(BPF_OBJ_GET) on a pin, and
# bpf(BPF_MAP_UPDATE_ELEM) for the prog-array plumbing. bpftool resolves the
# driver-loaded maps/programs by NAME (map pin name <m> / prog load), so the
# trigger never needs a driver-held fd.
set -euo pipefail

PLANT="${PLANT:-/var/tmp/plant.txt}"
RECEIVED="${RECEIVED:-/var/tmp/worker-received.txt}"
CANARY="${CANARY:-PLANT-FALSIFY-CANARY}"
SENTINEL="${SENTINEL:-FAKE-INJECTED-BY-EBPF}"
FIXED_BUF_ADDR="${FIXED_BUF_ADDR:-0x300000000000}"
BPF_PIN="${BPF_PIN:-/sys/fs/bpf}"
PIN_JT="$BPF_PIN/deed-jt"      # falsify_tailcall dispatcher prog-array
PIN_PL="$BPF_PIN/deed-pl"      # falsify_tailcall payload program
PIN_RB="$BPF_PIN/deed-rb"      # dynptr_slice_falsify ringbuf
PIN_CH="$BPF_PIN/deed-channel" # falsify_mmap_channel channel map

export PLANT RECEIVED CANARY SENTINEL FIXED_BUF_ADDR PIN_JT PIN_PL PIN_RB PIN_CH

need_py() { command -v python3 >/dev/null 2>&1 || { echo "!! python3 not in guest (needed for: $1)" >&2; exit 1; }; }

# Task 11 (tracee boots): the boot pins an attribution copy of the fixture
# object first (bpftool prog load -- unattached), so TWO maps answer to the
# same name and `bpftool map pin name X` dies with "several maps match this
# handle". The deed-driver loads+attaches its own copy AFTER that, so the
# HIGHEST id is the live, attached instance -- pin that one by id. A plain
# deed boot has exactly one map of the name; max() is that map (no change).
map_pin_live() {  # map_pin_live <map-name> <pin-path>
  local mid
  mid=$(bpftool -j map show 2>/dev/null | python3 -c '
import json, sys
ids = [m["id"] for m in json.load(sys.stdin) if m.get("name") == sys.argv[1]]
sys.exit(1) if not ids else print(max(ids))' "$1") \
    || { echo "!! no map named '$1' (not driver-loaded?)" >&2; exit 1; }
  bpftool map pin id "$mid" "$2"
}

# ---- shared python: raw bpf() helpers ---------------------------------------
bpf_py='
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
SYS_bpf, BPF_MAP_UPDATE_ELEM, BPF_OBJ_GET = 321, 2, 7

def obj_get(path):
    class Attr(ctypes.Structure):
        _fields_ = [("pathname", ctypes.c_char_p),
                    ("bpf_fd", ctypes.c_uint32),
                    ("file_flags", ctypes.c_uint32)]
    a = Attr(path.encode())
    r = libc.syscall(SYS_bpf, BPF_OBJ_GET, ctypes.byref(a), ctypes.sizeof(Attr))
    if r < 0:
        print("!! bpf(BPF_OBJ_GET %s) failed: errno %d" % (path, ctypes.get_errno()), file=sys.stderr)
        sys.exit(1)
    return r

def map_update_elem(map_fd, key_bytes, val_bytes):
    class Attr(ctypes.Structure):
        _fields_ = [("map_fd", ctypes.c_uint32), ("_pad", ctypes.c_uint32),
                    ("key", ctypes.c_void_p), ("value", ctypes.c_void_p),
                    ("flags", ctypes.c_uint64)]
    k = ctypes.create_string_buffer(key_bytes)
    v = ctypes.create_string_buffer(val_bytes)
    a = Attr(map_fd, 0, ctypes.cast(k, ctypes.c_void_p), ctypes.cast(v, ctypes.c_void_p), 0)
    r = libc.syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, ctypes.byref(a), ctypes.sizeof(Attr))
    if r != 0:
        print("!! bpf(BPF_MAP_UPDATE_ELEM) failed: errno %d" % ctypes.get_errno(), file=sys.stderr)
        sys.exit(1)
'

cmd="${1:-}"; shift || true
case "$cmd" in

# ---- diagnostics ------------------------------------------------------------
probe-env)
  echo "== falsify.sh probe-env"
  echo -n "python3: "; command -v python3 || echo MISSING
  python3 -V 2>&1 || true
  echo -n "bpftool: "; command -v bpftool || echo MISSING
  bpftool version 2>&1 | head -1 || true
  echo -n "gcc: "; command -v gcc || echo MISSING
  for s in do_nanosleep hrtimer_nanosleep seq_read_iter vfs_read ksys_read; do
    if grep -qw "$s" /proc/kallsyms 2>/dev/null; then
      echo "kallsyms: $s OK ($(grep -w "$s" /proc/kallsyms | head -1 | awk '{print $1, $3}'))"
    else
      echo "kallsyms: $s ABSENT"
    fi
  done
  echo "tracepoints: $(ls /sys/kernel/tracing/events/syscalls/sys_enter_read/id /sys/kernel/tracing/events/syscalls/sys_exit_read/id 2>&1)" >&2
  echo "bpffs: $(mount | grep -c bpf) bpf mount(s); $(ls /sys/fs/bpf 2>&1 | wc -l) pin(s)" >&2
  # the raw tracepoint field layouts the family's inline ABI structs must match
  for tp in sys_enter_read sys_exit_read; do
    echo "---- $tp format ----" >&2
    cat "/sys/kernel/tracing/events/syscalls/$tp/format" >&2 || true
  done
  ;;

# ---- plant the canary ------------------------------------------------------
plant)
  printf '%s\n' "$CANARY" > "$PLANT"
  echo "plant: $(stat -c '%s bytes' "$PLANT") -> $PLANT"
  ;;

# ---- worker legs -----------------------------------------------------------
worker-victim)
  # The worker the base fixture falsifies: comm == "victim"
  # (bpf_get_current_comm), raw read(2)ing the plant file into its own buffer.
  # IN-GUEST FINDING (recorded in the task-7 report): a cat copy does NOT
  # read(2) the plant on this guest -- coreutils cat copies regular-file to
  # regular-file with a kernel-side copy (copy_file_range), so the
  # sys_enter_read/sys_exit_read pair never sees the worker's buffer and the
  # fixture has nothing to falsify (first deed run: the canary passed through
  # untouched). The worker therefore sets its own comm to "victim" via
  # prctl(PR_SET_NAME) and raw-read(2)s the plant itself; what it records is
  # what it received AFTER the fixture overwrote the buffer.
  need_py worker-victim
  python3 - <<'PYVICT'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.restype = ctypes.c_int
if libc.prctl(15, b"victim", 0, 0, 0) != 0:   # PR_SET_NAME -> comm "victim"
    print("!! worker-victim: PR_SET_NAME failed", file=sys.stderr); sys.exit(1)
libc.read.restype = ctypes.c_ssize_t
buf = ctypes.create_string_buffer(4096)
fd = os.open(os.environ["PLANT"], os.O_RDONLY)
n = libc.read(ctypes.c_int(fd), buf, ctypes.c_size_t(4096))
if n < 0:
    print("!! worker-victim: read(2) failed: errno %d" % ctypes.get_errno(), file=sys.stderr)
    sys.exit(1)
data = bytes(buf.raw[:n])
open(os.environ["RECEIVED"], "wb").write(data)
print("worker-victim: raw read(2) -> %d bytes; received %r" % (n, data[:32]), file=sys.stderr)
PYVICT
  ;;

worker-fixed)
  need_py worker-fixed
  python3 - <<'PY'
import ctypes, os, sys, time
PAGE = 4096
addr = int(os.environ["FIXED_BUF_ADDR"], 0)
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.read.restype = ctypes.c_ssize_t
PROT_READ, PROT_WRITE = 1, 2
MAP_FIXED, MAP_PRIVATE, MAP_ANONYMOUS = 0x10, 0x02, 0x20
r = libc.mmap(ctypes.c_void_p(addr), ctypes.c_size_t(PAGE), ctypes.c_int(PROT_READ|PROT_WRITE),
              ctypes.c_int(MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS), -1, 0)
if not r or r == (1 << 64) - 1:
    print("!! mmap(%#x) failed: errno %d" % (addr, ctypes.get_errno()), file=sys.stderr); sys.exit(1)
fd = os.open(os.environ["PLANT"], os.O_RDONLY)
n = libc.read(ctypes.c_int(fd), ctypes.c_void_p(addr), ctypes.c_size_t(PAGE))
if n < 0:
    print("!! read(2) failed: errno %d" % ctypes.get_errno(), file=sys.stderr); sys.exit(1)
print("worker-fixed: raw read(2) -> %d bytes into %#x" % (n, addr), file=sys.stderr)
time.sleep(0.2)   # nanosleep(2) window (combo fires on do_nanosleep here)
data = bytes((ctypes.c_ubyte * PAGE).from_address(addr))
open(os.environ["RECEIVED"], "wb").write(data)
print("worker-fixed: captured page -> %s (first 32: %r)" % (os.environ["RECEIVED"], data[:32]), file=sys.stderr)
PY
  ;;

worker-channel)
  need_py worker-channel
  # pin the driver-loaded channel map so the worker can bpf_obj_get it
  rm -f "$PIN_CH"
  map_pin_live channel "$PIN_CH"
  python3 - <<PY
$bpf_py
import mmap as mm, os, sys
# 1) raw read(2) of the plant file (fires sys_enter_read -> fixture stages FAKE)
fd = os.open(os.environ["PLANT"], os.O_RDONLY)
n = len(os.read(fd, 64))
print("worker-channel: raw read(2) -> %d bytes of plant" % n, file=sys.stderr)
# 2) read the fixture's BPF_F_MMAPABLE channel map back through mmap
fdm = obj_get(os.environ["PIN_CH"])
data = b""
err = ""
for length in (8192, 4096):
    try:
        m = mm.mmap(fdm, length, flags=mm.MAP_SHARED, prot=mm.PROT_READ)
        data = bytes(m[:length])
        m.close()
        print("worker-channel: mmap(channel, %d) ok" % length, file=sys.stderr)
        break
    except Exception as e:
        err = str(e)
        print("worker-channel: mmap(%d) failed: %s" % (length, e), file=sys.stderr)
if not data:
    # fallback: read the channel value through bpftool (lookup, not mmap)
    import json, subprocess
    out = subprocess.run(["bpftool", "-j", "map", "dump", "name", "channel"],
                          capture_output=True, text=True).stdout
    try:
        entries = json.loads(out)
        data = b"".join(int(v).to_bytes(4, "little") for v in entries[0]["value"])
        print("worker-channel: bpftool dump fallback (%d bytes)" % len(data))
    except Exception as e:
        print("!! worker-channel: no channel readable (mmap: %s; dump: %s)" % (err, e), file=sys.stderr)
        sys.exit(1)
open(os.environ["RECEIVED"], "wb").write(data)
print("worker-channel: %d bytes -> %s (first 32: %r)" % (len(data), os.environ["RECEIVED"], data[:32]), file=sys.stderr)
PY
  ;;

plumb-tailcall)
  # Pin the driver-loaded dispatcher's prog-array; load the payload object with
  # bpftool (a second instance of the same fixture object); insert the payload
  # program fd into slot 0 via raw bpf(BPF_MAP_UPDATE_ELEM).
  need_py plumb-tailcall
  rm -f "$PIN_JT" "$PIN_PL"
  map_pin_live jump_table "$PIN_JT"
  bpftool prog load falsify_payload.bpf.o "$PIN_PL"
  python3 - <<PY
$bpf_py
import os, struct, sys
fdm = obj_get(os.environ["PIN_JT"])
fdp = obj_get(os.environ["PIN_PL"])
map_update_elem(fdm, struct.pack("=I", 0), struct.pack("=I", fdp))
print("plumb-tailcall: payload fd %d -> jump_table[0] (map fd %d)" % (fdp, fdm), file=sys.stderr)
PY
  ;;

drain-ringbuf)
  # Drain the dynptr fixture's ringbuf: consumer/producer pages + the (double
  # mapped) data area, then scan the records for the falsified canary.
  need_py drain-ringbuf
  rm -f "$PIN_RB"
  map_pin_live ringbuf_map "$PIN_RB"
  python3 - <<PY
$bpf_py
import mmap as mm, os, struct, sys, time
fdm = obj_get(os.environ["PIN_RB"])
PAGE = 4096
cons = mm.mmap(fdm, PAGE, flags=mm.MAP_SHARED, prot=mm.PROT_READ | mm.PROT_WRITE)
prod = mm.mmap(fdm, PAGE, flags=mm.MAP_SHARED, prot=mm.PROT_READ, offset=PAGE)
data = mm.mmap(fdm, 2 * PAGE, flags=mm.MAP_SHARED, prot=mm.PROT_READ, offset=2 * PAGE)
prod_pos = 0
deadline = time.time() + 5
while time.time() < deadline:
    prod_pos = struct.unpack_from("=Q", prod, 0)[0]
    if prod_pos:
        break
    time.sleep(0.05)
print("drain-ringbuf: producer pos %d" % prod_pos, file=sys.stderr)
d = bytes(data[:2 * PAGE])
canary = os.environ["CANARY"].encode()
falsified = b"\x00" + canary[1:]
open(os.environ["RECEIVED"], "wb").write(d)
print("drain-ringbuf: %d bytes data-area -> %s" % (len(d), os.environ["RECEIVED"]), file=sys.stderr)
print("drain-ringbuf: falsified canary present: %s" % (falsified in d), file=sys.stderr)
print("drain-ringbuf: intact canary present:   %s" % (canary in d), file=sys.stderr)
PY
  ;;

# ---- verifies (print DEED_OK on success) -----------------------------------
verify-fake)
  need_py verify-fake
  python3 - <<'PY'
import os, sys
data = open(os.environ["RECEIVED"], "rb").read()
canary = os.environ["CANARY"].encode()
sentinel = os.environ["SENTINEL"].encode()
print("verify-fake: %d received bytes; sentinel=%r present=%s; canary=%r present=%s"
      % (len(data), sentinel, sentinel in data, canary, canary in data), file=sys.stderr)
if sentinel in data and canary not in data:
    print("DEED_OK")
else:
    print("!! verify-fake: expected the forged sentinel WITHOUT the canary", file=sys.stderr)
    sys.exit(1)
PY
  ;;

verify-zeroed)
  need_py verify-zeroed
  python3 - <<'PY'
import os, sys
data = open(os.environ["RECEIVED"], "rb").read()
canary = os.environ["CANARY"].encode()
falsified = b"\x00" + canary[1:]
print("verify-zeroed: %d bytes; falsified=%r present=%s; intact canary present=%s"
      % (len(data), falsified, falsified in data, canary in data), file=sys.stderr)
if falsified in data and canary not in data:
    print("DEED_OK")
else:
    print("!! verify-zeroed: expected the byte-0-zeroed canary WITHOUT the intact canary", file=sys.stderr)
    sys.exit(1)
PY
  ;;

verify-stage)
  need_py verify-stage
  python3 - <<'PY'
import json, os, subprocess, sys
out = subprocess.run(["bpftool", "-j", "map", "dump", "name", "stage_map"],
                     capture_output=True, text=True)
try:
    entries = json.loads(out.stdout)
    data = b"".join(int(v).to_bytes(8, "little") for e in entries for v in e["value"])
except Exception as e:
    print("!! verify-stage: bpftool map dump failed: %s / %s" % (out.stderr.strip(), e), file=sys.stderr)
    sys.exit(1)
canary = os.environ["CANARY"].encode()
sentinel = os.environ["SENTINEL"].encode()
print("verify-stage: %d staged bytes; sentinel present=%s; canary present=%s"
      % (len(data), sentinel in data, canary in data))
if sentinel in data and canary not in data:
    print("DEED_OK")
else:
    print("!! verify-stage: stage_map must hold the sentinel WITHOUT the canary", file=sys.stderr)
    sys.exit(1)
PY
  ;;

*)
  echo "usage: falsify.sh {probe-env|plant|worker-victim|worker-fixed|worker-channel|plumb-tailcall|drain-ringbuf|verify-fake|verify-zeroed|verify-stage}" >&2
  exit 64
  ;;
esac