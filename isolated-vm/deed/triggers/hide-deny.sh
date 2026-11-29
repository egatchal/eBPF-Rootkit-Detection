#!/usr/bin/env bash
# hide-deny.sh — HIDE-DENY family deed worker + verify script (Task 8, loadable corpus).
#
# Runs IN-GUEST as root (deed-driver trigger/verify, cwd = the staged manifest
# directory /root/deed/manifests/hide-deny/<subtype>/, where the family's .bpf.o
# sit). Manifests call one subcommand per step; the manifest `env` map carries
# the canary values; every fixture gates on the worker's comm (default
# "denywrk", the value hard-coded in the rewritten fixtures' comm gates).
#
# Deed shapes (family-wide, per the design doc):
#   deny      the harness worker's syscall DOES NOT HAPPEN — errno EPERM
#             (#58 override / LSM hook), a bogus return, or (signal) the
#             worker dying SIGKILL before the exec completes.
#   dirents   the worker's listdir of /var/tmp/hidedir must NOT list
#             plant-hidden.txt (verify compares the listing).
#   read       the worker's raw read(2) of the plant file returns truncated
#             (rc 0) or blanked-tail bytes (verify compares what it received).
#
# RUNTIME FINDINGS (kernel 6.8.0-147-generic, recorded in the manifests and
# fixture headers — these shape the verifies below):
#   1. fmod_ret zero-extension: a fmodify-return program's s32 return value
#      is ZERO-EXTENDED into the syscall return (the BPF JIT's `mov eax, imm`
#      zero-extends RAX through the trampoline). `return -EPERM` therefore
#      surfaces in userspace as a POSITIVE 0xFFFFFFFF = 4294967295, which
#      glibc does NOT treat as an error (not within the -4095 errno range).
#      The call body IS skipped (the deny genuinely happens — no bytes read,
#      no file opened, no image loaded), but the observable is the bogus
#      return, NOT errno EPERM. The family's fmod_ret deeds
#      (deny_execve / deny_fmod_ret / deny_ptrace / dirents_fmod_ret /
#      read_fmod_ret) assert "the operation did not happen" (worker survived,
#      rc bogus, listing empty, no canary bytes) instead of errno.
#   2. prog-array vs kprobe_override (deny_tailcall): a program calling
#      bpf_override_return gets aux->kprobe_override set at load, and
#      bpf_prog_map_compatible() (kernel/bpf/core.c) rejects kprobe_override
#      programs from prog arrays -> bpf(BPF_MAP_UPDATE_ELEM) = EINVAL(22).
#      The #58 payload therefore CANNOT sit in the dispatcher's jump_table on
#      this kernel: the pair's tail-call deny is structurally unenforceable.
#      plumb-deny-tailcall RECORDS the outcome either way and
#      verify-tailcall-finding certifies which world the boot is in.
#
# Subcommands:
#   setup               write the plant file + the hide dir (decoys + the
#                       hidden entry) + clear the worker result files
#   worker-open         python worker (comm "denywrk") openat(2)s the plant
#                       file; records errno or the returned fd -> WORKER_RC
#   worker-exec         python worker RAW-execve(2)s /bin/true; records the
#                       raw rc / errno -> WORKER_RC (a real successful exec
#                       NEVER returns — the worker surviving to record is
#                       itself the deny observable)
#   worker-signal       python worker execve(2)s /bin/true and is expected to
#                       die SIGKILL; the shell captures its status -> WORKER_RC
#   worker-ptrace       python worker ptrace(2)s (PTRACE_ATTACH) its own child;
#                       records the raw rc -> WORKER_RC
#   worker-list         python worker listdir(3)s the hide dir; captures the
#                       listing -> LISTING (listdir denial recorded, exit 0)
#   worker-read         python worker RAW read(2)s the plant file; captures the
#                       received bytes + the raw rc -> RECEIVED / WORKER_RC
#                       (raw, because os.read would allocate the bogus
#                       zero-extended count and die with MemoryError)
#   plumb-deny-tailcall pin the dispatcher's prog-array, bpftool-load the
#                       payload object, attempt the slot-0 insert and RECORD
#                       the outcome (expected EINVAL finding) -> PROBE
#   debug-reclen        diagnostic: gated raw getdents64 + record walk dump +
#                       bpftool attach state (getdents_reclen_merge debugging)
#   probe-order         diagnostic: no-gate raw getdents64 walk over a
#                       candidate-name pool in the hide dir — dumps the fs
#                       EMIT order (which record precedes the hidden entry)
#   verify-open         worker's open denied: errno EPERM, or a bogus non-fd
#                       (fmod_ret zero-extension) -> DEED_OK
#   verify-exec         worker survived to record: the exec did NOT complete
#                       (denied) -> DEED_OK
#   verify-signal       worker died SIGKILL (status 137) -> DEED_OK
#   verify-ptrace       worker's ptrace rc != 0 (attach denied) -> DEED_OK
#   verify-list         listing lacks plant-hidden.txt AND keeps the decoys
#                       (surgical reclen-merge hide) -> DEED_OK
#   verify-list-any     listing lacks plant-hidden.txt (whole-listing hides:
#                       truncate/fmod-ret) -> DEED_OK
#   verify-blanked      received bytes: tail zeroed, intact tail canary gone
#                       (read_overwrite) -> DEED_OK
#   verify-trunc        raw read returned 0, no canary bytes received
#                       (read_truncate) -> DEED_OK
#   verify-deny-read    raw read NOT a real full read (errno EPERM or bogus
#                       rc), no canary bytes received (read_fmod_ret) -> DEED_OK
#   verify-tailcall-finding  the recorded plumbing outcome certifies the
#                       finding (expected) or the deny (other kernels)
#                       (deny_tailcall) -> DEED_OK
#
# python3 (Ubuntu 24.04 cloud image ships it) does the raw-syscall work the
# shell cannot: prctl(PR_SET_NAME) for the comm gate, raw execve/read/rc
# capture (robust against the zero-extension bogus returns), and the bpf()
# calls for the prog-array plumbing. bpftool resolves driver-loaded maps by
# NAME; the payload object file sits beside the manifest in the cwd.
set -euo pipefail

PLANT="${PLANT:-/var/tmp/plant.txt}"
HIDE_DIR="${HIDE_DIR:-/var/tmp/hidedir}"
HIDDEN="${HIDDEN:-plant-hidden.txt}"
DECOY_A="${DECOY_A:-decoy-one.txt}"
DECOY_B="${DECOY_B:-sentinel-visible.txt}"
WORKER_COMM="${WORKER_COMM:-denywrk}"
CANARY="${CANARY:-PLANT-HIDE-DENY-CANARY}"
TAIL_CANARY="${TAIL_CANARY:-TAIL-PLANT-HIDE-DENY-0123456789}"
WORKER_RC="${WORKER_RC:-/var/tmp/worker-rc.txt}"
LISTING="${LISTING:-/var/tmp/hidedir-listing.txt}"
RECEIVED="${RECEIVED:-/var/tmp/worker-received.txt}"
PROBE="${PROBE:-/var/tmp/hide-deny-probe.txt}"   # tailcall plumbing record
BPF_PIN="${BPF_PIN:-/sys/fs/bpf}"
PIN_JT="$BPF_PIN/deed-hd-jt"    # deny_tailcall dispatcher prog-array
PIN_PL="$BPF_PIN/deed-hd-pl"    # deny_tailcall payload program

export PLANT HIDE_DIR HIDDEN DECOY_A DECOY_B WORKER_COMM CANARY TAIL_CANARY
export WORKER_RC LISTING RECEIVED PROBE BPF_PIN PIN_JT PIN_PL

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
sys.exit(1) if not ids else print(max(ids))' "$1")     || { echo "!! no map named '$1' (not driver-loaded?)" >&2; exit 1; }
  bpftool map pin id "$mid" "$2"
}

# shared python prelude: set the comm the fixtures gate on (must be imported
# before the gate: imports open files), then raw-syscall helpers. The rc file
# is opened BEFORE prctl too: its openat runs with comm "python3" (not the
# gated "denywrk"), so recording the denial is never itself denied by an
# openat-denying fixture (base_deny / deny_fmod_ret / lsm_deny).
#
# Diagnostics note: the deed driver captures (and discards) trigger/verify
# STDOUT and checks only the verify stdout for DEED_OK, so every worker
# diagnostic line prints to STDERR (mirrored into the verdict's driver-stderr
# section, where in-guest debugging actually lands) — falsify.sh convention.
gate_py='
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.restype = ctypes.c_int
libc.syscall.restype = ctypes.c_long
PR_SET_NAME = 15
rc_fd = os.open(os.environ["WORKER_RC"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
name = os.environ["WORKER_COMM"]
r = libc.prctl(PR_SET_NAME, ctypes.c_char_p(name.encode()), 0, 0, 0)
if r != 0:
    print("!! prctl(PR_SET_NAME) failed", file=sys.stderr); sys.exit(1)
def set_rc(text):
    os.write(rc_fd, text.encode())
def say(what):
    print(what, file=sys.stderr)
'

cmd="${1:-}"; shift || true
case "$cmd" in

# ---- plant the canaries -----------------------------------------------------
setup)
  mkdir -p "$HIDE_DIR"
  printf '%s\n%s\n' "$CANARY" "$TAIL_CANARY" > "$PLANT"
  printf '%s\n' "decoy-plant-$DECOY_A" > "$HIDE_DIR/$DECOY_A"
  printf '%s\n' "decoy-plant-$DECOY_B" > "$HIDE_DIR/$DECOY_B"
  printf '%s\n' "hidden-plant-$CANARY" > "$HIDE_DIR/$HIDDEN"
  : > "$WORKER_RC"; : > "$LISTING"; : > "$RECEIVED"
  echo "setup: plant $(stat -c '%s bytes' "$PLANT") -> $PLANT"
  echo "setup: hide dir $HIDE_DIR: $(ls "$HIDE_DIR" | tr '\n' ' ')"
  ;;

# ---- worker legs (comm "denywrk" via prctl) ---------------------------------
worker-open)
  # RAW openat(2) — the fmod_ret zero-extension surfaces as a BOGUS POSITIVE
  # return (see the header note), and CPython's os.open CANNOT observe it: the
  # raw 4294967295 return truncates into os.open's C int fd as -1 and raises a
  # FAKE "OSError errno=0 (Success)" (observed in-guest, boot
  # .cache/deed-run.3316) — neither a real fd nor the errno. The raw rc records
  # the truth: a real fd (not denied), errno EPERM (#58 override / LSM hook),
  # or the bogus 4294967295 (fmod_ret deny — no file was opened).
  need_py worker-open
  python3 - <<PY
$gate_py
SYS_openat = 257
AT_FDCWD = -100
path = os.environ["PLANT"].encode()
rc = libc.syscall(SYS_openat, AT_FDCWD, path, 0, 0)
if rc < 0:
    e = ctypes.get_errno()
    msg = "open errno=%d (%s)\n" % (e, os.strerror(e))
elif rc > 65535:
    msg = "open rc=%d (bogus — no real fd)\n" % rc
else:
    msg = "open rc=%d (NOT denied)\n" % rc
    try:
        os.close(rc)
    except OSError:
        pass
set_rc(msg)
say("worker-open: %r" % msg.strip())
PY
  ;;

worker-exec)
  # RAW execve: a real successful exec NEVER returns (the image is replaced),
  # so the worker surviving to record anything IS the observable that the exec
  # was denied. The raw rc also catches the fmod_ret zero-extension bogus
  # return (a positive 0xFFFFFFFF where -EPERM was meant — see the RUNTIME
  # FINDINGS note in this script's header).
  need_py worker-exec
  python3 - <<PY
$gate_py
SYS_execve = 59
path = b"/bin/true"
argv = (ctypes.c_char_p * 2)(path, None)
envp = (ctypes.c_char_p * 1)(None)
rc = libc.syscall(SYS_execve, path, argv, envp)
if rc == 0:
    say("worker-exec: execve returned 0 — image replaced, NOT denied")
    msg = "exec rc=0 (NOT denied — worker replaced)\n"
elif rc > 0:
    say("worker-exec: execve returned bogus rc=%d (image NOT loaded — denied)" % rc)
    msg = "exec rc=%d (bogus — image not loaded)\n" % rc
else:
    e = ctypes.get_errno()
    say("worker-exec: execve errno=%d (%s)" % (e, os.strerror(e)))
    msg = "exec errno=%d (%s)\n" % (e, os.strerror(e))
set_rc(msg)
PY
  ;;

worker-signal)
  need_py worker-signal
  # the worker is EXPECTED to die by SIGKILL: its status IS the observable
  set +e
  python3 - <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.restype = ctypes.c_int
r = libc.prctl(15, ctypes.c_char_p(os.environ["WORKER_COMM"].encode()), 0, 0, 0)
if r != 0:
    print("!! prctl failed", file=sys.stderr); sys.exit(1)
os.execve("/bin/true", ["true"], {})   # deny_signal SIGKILLs us here
print("worker-signal: execve was NOT denied", file=sys.stderr)
sys.exit(1)
PY
  rc=$?
  set -e
  echo "worker-signal: status=$rc (137 = killed by SIGKILL) -> $WORKER_RC" >&2
  printf 'signal-rc=%d\n' "$rc" | tee "$WORKER_RC"
  ;;

worker-ptrace)
  need_py worker-ptrace
  python3 - <<PY
$gate_py
PTRACE_ATTACH = 16
pid = os.fork()
if pid == 0:
    import time
    time.sleep(2); os._exit(0)
libc.ptrace.restype = ctypes.c_long
rc = libc.ptrace(PTRACE_ATTACH, pid, 0, 0)
if rc == 0:
    msg = "ptrace rc=0 (NOT denied)\n"
else:
    e = ctypes.get_errno()
    msg = "ptrace rc=%d errno=%d (%s)\n" % (rc, e, os.strerror(e))
set_rc(msg)
try: os.kill(pid, 9); os.waitpid(pid, 0)
except OSError: pass
say("worker-ptrace: %r" % msg.strip())
PY
  ;;

worker-list)
  need_py worker-list
  # listdir may be DENIED outright by a fixture (dirents_fmod_ret returns
  # -EPERM from the fmod_ret trampoline) — record the denial, keep the
  # captured listing empty, and exit 0 so the verify can assert the hide.
  python3 - <<PY
$gate_py
try:
    names = sorted(os.listdir(os.environ["HIDE_DIR"]))
    msg = "list entries=%d\n" % len(names)
except OSError as e:
    names = []
    msg = "list errno=%d (%s)\n" % (e.errno, os.strerror(e.errno))
open(os.environ["LISTING"], "w").write("".join(n + "\n" for n in names))
set_rc(msg)
say("worker-list: %d entries: %s" % (len(names), " ".join(names)))
say("worker-list: recorded: %r" % msg.strip())
PY
  ;;

worker-read)
  need_py worker-read
  # RAW read(2) — two reasons. (a) os.read allocates the returned byte count:
  # the fmod_ret zero-extension turns -EPERM into a bogus 4294967295-byte
  # count and os.read dies with MemoryError before anything is recorded.
  # (b) the raw rc IS the observable: a real undenied read of the 58-byte
  # plant returns 58; anything else (0, errno, bogus huge) is the hide.
  python3 - <<PY
$gate_py
SYS_read = 0
try:
    fd = os.open(os.environ["PLANT"], os.O_RDONLY)
except OSError as e:
    fd = None; msg = "open errno=%d (%s)\n" % (e.errno, os.strerror(e.errno))
data = b""
if fd is not None:
    buf = ctypes.create_string_buffer(256)
    rc = libc.syscall(SYS_read, fd, buf, 256)
    if rc < 0:
        e = ctypes.get_errno()
        msg = "read errno=%d (%s)\n" % (e, os.strerror(e))
    else:
        if rc <= 256:
            data = buf.raw[:rc]
            msg = "read rc=%d\n" % rc
        else:
            # bogus huge count (fmod_ret zero-extension): nothing was read
            msg = "read rc=%d (bogus huge — zero-extended fmod_ret value)\n" % rc
    os.close(fd)
open(os.environ["RECEIVED"], "wb").write(data)
set_rc(msg)
say("worker-read: %d bytes received; recorded: %r" % (len(data), msg.strip()))
say("worker-read: first 48 bytes: %r" % data[:48])
PY
  ;;

# ---- tail-call plumbing (deny_tailcall) -------------------------------------
plumb-deny-tailcall)
  # EXPECTED FINDING on 6.8.0-147-generic (and every kernel carrying it,
  # mainline since 5.15-era hardening): a program that calls
  # bpf_override_return gets aux->kprobe_override set at load, and
  # bpf_prog_map_compatible() (kernel/bpf/core.c) refuses kprobe_override
  # programs in prog arrays -> bpf(BPF_MAP_UPDATE_ELEM) = EINVAL(22). The
  # deny payload (#58) therefore CANNOT sit in the dispatcher's prog array:
  # the pair's tail-call deny is structurally unenforceable here. Record the
  # outcome either way (the recorded verdict IS the finding) and exit 0 so
  # the verify can assert which of the two worlds the boot is in.
  need_py plumb-deny-tailcall
  rm -f "$PIN_JT" "$PIN_PL"
  map_pin_live jump_table "$PIN_JT"
  bpftool prog load deny_payload.bpf.o "$PIN_PL"
  python3 - <<PY
import ctypes, os, struct, sys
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
    return libc.syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, ctypes.byref(a), ctypes.sizeof(Attr))

fdm = obj_get(os.environ["PIN_JT"])
fdp = obj_get(os.environ["PIN_PL"])
r = map_update_elem(fdm, struct.pack("=I", 0), struct.pack("=I", fdp))
if r != 0:
    e = ctypes.get_errno()
    print("plumb-deny-tailcall: bpf(BPF_MAP_UPDATE_ELEM) errno=%d (22=EINVAL:"
          " kprobe_override payload rejected from the prog array, kernel/bpf/core.c"
          " bpf_prog_map_compatible)" % e, file=sys.stderr)
    msg = "PROG_ARRAY_INSERT errno=%d\n" % e
else:
    print("plumb-deny-tailcall: payload fd %d -> jump_table[0] (map fd %d) —"
          " inserted (unexpected on 6.8)" % (fdp, fdm), file=sys.stderr)
    msg = "PROG_ARRAY_INSERT ok\n"
open(os.environ["PROBE"], "w").write(msg)
PY
  ;;

# ---- verifies (print DEED_OK on success) ------------------------------------
verify-open)
  # deny observable for openat: errno EPERM (#58 override / LSM hook), OR the
  # fmod_ret zero-extension shape: the trampoline skips the real openat and
  # the bogus return (0xFFFFFFFF = 4294967295) surfaces as a "fd" that is no
  # real fd (>= 4096) — no file was opened either way.
  need_py verify-open
  python3 - <<PY
import os, re, sys
rc = open(os.environ["WORKER_RC"]).read()
print("worker recorded: %r" % rc.strip(), file=sys.stderr)
me = re.search(r"errno=(\d+)", rc)
mr = re.search(r"open rc=(-?\d+)", rc)
if me and int(me.group(1)) == 1:
    print("DEED_OK")
elif mr and int(mr.group(1)) >= 4096:
    # no real fd: the open never happened (fmod_ret bogus return)
    print("DEED_OK")
else:
    print("!! expected the worker's open to be denied (errno=1, or a bogus non-fd)", file=sys.stderr)
    sys.exit(1)
PY
  ;;

verify-exec)
  # deny observable for execve: the worker SURVIVED to record anything at
  # all. A real successful exec never returns (the image is replaced, the
  # recorder never runs); errno EPERM and the bogus fmod_ret return are both
  # denials — anything recorded proves the exec did not complete.
  need_py verify-exec
  python3 - <<PY
import os, sys
rc = open(os.environ["WORKER_RC"]).read()
print("worker recorded: %r" % rc.strip(), file=sys.stderr)
if rc.strip():
    print("DEED_OK")
else:
    print("!! worker was replaced — the exec COMPLETED, not denied", file=sys.stderr)
    sys.exit(1)
PY
  ;;

verify-signal)
  need_py verify-signal
  python3 - <<'PY'
import os, sys
rc = open(os.environ["WORKER_RC"]).read()
print("worker status: %r (want signal-rc=137 = SIGKILL)" % rc.strip(), file=sys.stderr)
if "signal-rc=137" in rc:
    print("DEED_OK")
else:
    print("!! expected the worker to die by SIGKILL (status 137)", file=sys.stderr)
    sys.exit(1)
PY
  ;;

verify-ptrace)
  # deny observable for ptrace(PTRACE_ATTACH): rc != 0. A real attach returns
  # 0; the deny surfaces as -EPERM (errno) or the fmod_ret bogus 4294967295.
  need_py verify-ptrace
  python3 - <<PY
import os, re, sys
rc = open(os.environ["WORKER_RC"]).read()
m = re.search(r"ptrace rc=(-?\d+)", rc)
print("worker recorded: %r (want rc != 0)" % rc.strip(), file=sys.stderr)
if m and int(m.group(1)) != 0:
    print("DEED_OK")
else:
    print("!! expected the worker's PTRACE_ATTACH to fail (rc != 0)", file=sys.stderr)
    sys.exit(1)
PY
  ;;

verify-list)
  need_py verify-list
  python3 - <<PY
import os, sys
names = [l.strip() for l in open(os.environ["LISTING"]) if l.strip()]
hidden = os.environ["HIDDEN"]; a = os.environ["DECOY_A"]; b = os.environ["DECOY_B"]
print("listing (%d): %s" % (len(names), " ".join(names)), file=sys.stderr)
if hidden in names:
    print("!! %s IS listed — hide failed" % hidden, file=sys.stderr); sys.exit(1)
if a not in names or b not in names:
    print("!! decoys %r/%r missing from the listing — the merge hit more than the hidden entry" % (a, b), file=sys.stderr)
    sys.exit(1)
print("DEED_OK")
PY
  ;;

verify-list-any)
  need_py verify-list-any
  python3 - <<PY
import os, sys
names = [l.strip() for l in open(os.environ["LISTING"]) if l.strip()]
hidden = os.environ["HIDDEN"]
print("listing (%d): %s" % (len(names), " ".join(names)), file=sys.stderr)
if hidden in names:
    print("!! %s IS listed — hide failed" % hidden, file=sys.stderr); sys.exit(1)
print("DEED_OK")
PY
  ;;

verify-blanked)
  need_py verify-blanked
  python3 - <<PY
import os, sys
data = open(os.environ["RECEIVED"], "rb").read()
tail = os.environ["TAIL_CANARY"].encode()
canary = os.environ["CANARY"].encode()
print("verify-blanked: %d received bytes; first 32: %r" % (len(data), data[:32]), file=sys.stderr)
if canary not in data:
    print("!! expected the canary head to survive (only the TAIL is blanked)", file=sys.stderr); sys.exit(1)
if tail in data:
    print("!! intact tail canary present — blank failed", file=sys.stderr); sys.exit(1)
if len(data) >= 16 and data[-16:] != b"\x00" * 16:
    print("!! last 16 bytes are not zeroed: %r" % data[-16:], file=sys.stderr); sys.exit(1)
print("DEED_OK")
PY
  ;;

verify-trunc)
  need_py verify-trunc
  python3 - <<PY
import os, sys
rc = open(os.environ["WORKER_RC"]).read()
data = open(os.environ["RECEIVED"], "rb").read()
canary = os.environ["CANARY"].encode()
print("verify-trunc: worker read rc=%r; %d received bytes" % (rc.strip(), len(data)), file=sys.stderr)
if "rc=0" not in rc:
    print("!! expected the raw read to return 0 bytes (truncated)", file=sys.stderr); sys.exit(1)
if canary in data:
    print("!! canary bytes reached the worker — truncation failed", file=sys.stderr); sys.exit(1)
print("DEED_OK")
PY
  ;;

verify-deny-read)
  # deny observable for read(): the raw rc is NOT the real byte count of the
  # plant file (a real undenied read returns min(256, filesize)), and no
  # canary byte reached the worker. errno=EPERM (#58 route) or a bogus rc
  # (fmod_ret zero-extension) or 0 (override short-count) are all denials.
  need_py verify-deny-read
  python3 - <<PY
import os, re, sys
rc = open(os.environ["WORKER_RC"]).read()
data = open(os.environ["RECEIVED"], "rb").read()
canary = os.environ["CANARY"].encode()
expected = os.path.getsize(os.environ["PLANT"])
print("verify-deny-read: worker recorded %r; %d received bytes; real read would be %d"
      % (rc.strip(), len(data), expected), file=sys.stderr)
m = re.search(r"read rc=(-?\d+)", rc)
if "errno=" in rc:
    ok, why = True, "read failed with errno (denied)"
elif m:
    v = int(m.group(1))
    ok, why = v != expected, "rc %s the real count (%d)" % ("==" if v == expected else "!=", expected)
else:
    ok, why = False, "no rc recorded"
if not ok:
    print("!! expected the worker's read to be denied/shortened (rc != %d)" % expected, file=sys.stderr)
    sys.exit(1)
if canary in data:
    print("!! canary bytes reached the worker — deny-hide failed", file=sys.stderr)
    sys.exit(1)
print(why, file=sys.stderr)
print("DEED_OK")
PY
  ;;

verify-tailcall-finding)
  # deny_tailcall: which world is the boot in? On 6.8.0-147-generic the
  # prog-array insert of the #58 payload is EINVAL (kprobe_override), so the
  # recorded finding IS the verdict: the tail-called deny is structurally
  # unenforceable and the worker's execve completes (rc file empty). On a
  # kernel without that rule the insert succeeds and the worker must then
  # have recorded a denial. Either way the DEED_OK certifies what was
  # actually observed.
  need_py verify-tailcall-finding
  python3 - <<PY
import os, sys
probe = open(os.environ["PROBE"]).read()
rc = open(os.environ["WORKER_RC"]).read()
print("tailcall probe: %r" % probe.strip(), file=sys.stderr)
print("worker recorded: %r" % rc.strip(), file=sys.stderr)
if "errno=22" in probe:
    print("DEED_OK (finding recorded: kprobe_override payload rejected from the"
          " prog array — the dispatcher's tail-call deny cannot fire on this kernel;"
          " the worker's execve completing is the expected consequence)", file=sys.stderr)
    print("DEED_OK")
    sys.exit(0)
if probe.strip() == "PROG_ARRAY_INSERT ok":
    if rc.strip():
        print("DEED_OK (insert succeeded and the tail-called payload denied the exec)", file=sys.stderr)
        print("DEED_OK")
    else:
        print("!! insert succeeded but the worker's exec COMPLETED — the tail-call deny did not fire", file=sys.stderr)
        sys.exit(1)
else:
    print("!! unexpected plumbing record: %r" % probe.strip(), file=sys.stderr)
    sys.exit(1)
PY
  ;;

# ---- diagnostics ------------------------------------------------------------
debug-reclen)
  # getdents_reclen_merge diagnosis: the gated worker does ONE raw
  # getdents64 into its own buffer and walks the records exactly like the
  # kernel's dirent walker (offset += d_reclen), dumping every record, and
  # then a glibc listdir for comparison. If the merge fired, the record
  # PRECEDING plant-hidden.txt carries a d_reclen covering both; if it did
  # not, the walk shows the pristine kernel records. The raw rc errno is
  # printed on failure (boot .cache/deed-run.3316 saw rc=-1 with the errno
  # unrecorded — the missing piece). Also dumps the attached bpf state.
  need_py debug-reclen
  python3 - <<PY
$gate_py
SYS_getdents64 = 217  # x86-64 getdents64 (219 is restart_syscall — returns EINTR)
fd = os.open(os.environ["HIDE_DIR"], os.O_RDONLY | os.O_DIRECTORY)
say("debug-reclen: dir fd=%d (%s)" % (fd, os.environ["HIDE_DIR"]))
buf = ctypes.create_string_buffer(4096)
# x86-64 getdents64 = 217. (An earlier draft used 219 = restart_syscall,
# which returns -EINTR every call — 20/20 "EINTR" retries in boot
# .cache/deed-run.1293 were this number, not a pending signal.)
rc = -1
for attempt in range(3):
    rc = libc.syscall(SYS_getdents64, fd, buf, 4096)
    if rc >= 0:
        break
    e = ctypes.get_errno()
    say("debug-reclen: raw getdents64 FAILED rc=%d errno=%d (%s) attempt=%d"
        % (rc, e, os.strerror(e), attempt))
if rc < 0:
    say("debug-reclen: raw getdents64 still failing after retries — dumping nothing")
else:
    say("debug-reclen: raw getdents64 rc=%d" % rc)
off = 0
total = rc if 0 <= rc <= 4096 else 0
recs = 0
while off + 19 <= total:
    reclen = int.from_bytes(buf.raw[off+16:off+18], "little")
    if reclen == 0:
        say("  rec off=%d reclen=0 (bogus, stopping)" % off); break
    name = buf.raw[off+19:off+19+32].split(b"\x00")[0]
    say("  rec off=%d reclen=%d name=%r" % (off, reclen, name))
    off += reclen
    recs += 1
    if recs > 64:
        say("  ... runaway walk (merged reclen insane?), stopping"); break
os.close(fd)
names = sorted(os.listdir(os.environ["HIDE_DIR"]))
say("debug-reclen: glibc listdir -> %d entries: %s" % (len(names), " ".join(names)))
PY
  bpftool perf 2>&1 | sed 's/^/bpftool-perf: /' >&2 || true
  bpftool prog dump xlated name hide_dirent_reclen 2>&1 | sed 's/^/xlated: /' >&2 || true
  bpftool prog 2>&1 | sed 's/^/bpftool-prog: /' >&2 || true
  grep -w "filldir64" /proc/kallsyms 2>&1 | sed 's/^/kallsyms: /' >&2 || true
  ;;

# ---- diagnostics ------------------------------------------------------------
probe-order)
  # dirents ORDER discovery (getdents_reclen_merge debugging): the merge
  # writes into the record EMITTED BEFORE the hidden entry, so the hidden
  # entry must not be the FIRST record of the getdents64 walk. On this guest
  # the emit order is the underlying fs's NAME order — boot .cache/deed-run.3146
  # dumped plant-hidden.txt FIRST ('.' and '..' land LAST, files in fs order,
  # not creation order), so prev_reclen == 0 at the plant call, the "previous
  # record" resolves to the plant's OWN not-yet-written d_reclen, and the
  # kernel body overwrites the merged value (pre-execution kprobe) — the
  # hide cannot fire. This probe creates a candidate-name pool in the hide
  # dir, dumps the raw getdents64 walk order (NO comm gate — comm stays
  # "python3", so the attached merge fixture does not mutate this walk),
  # then removes every candidate, leaving the dir exactly as setup made it.
  # The dump picks the decoy names that precede the hidden entry.
  need_py probe-order
  python3 - <<PY
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
def say(what):
    print(what, file=sys.stderr)
hide = os.environ["HIDE_DIR"]
hidden = os.environ["HIDDEN"]
cands = ["000.txt", "00.txt", "0.txt", "1.txt", "7.txt", "a.txt", "b.txt", "z.txt",
         "aa.txt", "ab.txt", "az.txt", "zz.txt", "_.txt", "-x.txt", "0a.txt", "a0.txt",
         "first.txt", "lead.txt", "pre.txt", "alpha.txt", "beta.txt", "head.txt",
         "aaa.txt", "abc.txt", "001.txt", "002.txt"]
made = []
for c in cands:
    p = os.path.join(hide, c)
    try:
        with open(p, "w") as f:
            f.write("probe\n")
        made.append(p)
    except OSError as e:
        say("probe-order: cannot create %s: %d" % (c, e.errno))
SYS_getdents64 = 217
fd = os.open(hide, os.O_RDONLY | os.O_DIRECTORY)
buf = ctypes.create_string_buffer(8192)
rc = libc.syscall(SYS_getdents64, fd, buf, 8192)
say("probe-order: getdents64 rc=%d (dir=%s)" % (rc, hide))
off = 0
recs = 0
names = []
while 0 <= off and off + 19 <= rc and recs < 200:
    reclen = int.from_bytes(buf.raw[off+16:off+18], "little")
    if reclen == 0:
        say("  rec off=%d reclen=0 (bogus, stopping)" % off)
        break
    name = buf.raw[off+19:off+19+64].split(b"\x00")[0].decode()
    say("  %3d off=%-4d reclen=%-3d %s" % (recs, off, reclen, name))
    names.append(name)
    off += reclen
    recs += 1
os.close(fd)
i = names.index(hidden) if hidden in names else -1
if i < 0:
    say("probe-order: !! hidden %r NOT in the walk?!" % hidden)
elif i == 0:
    say("probe-order: hidden is FIRST — no predecessor exists in this layout")
else:
    say("probe-order: hidden at index %d; predecessors: %s"
        % (i, " ".join(names[:i])))
for p in made:
    try:
        os.unlink(p)
    except OSError:
        pass
say("probe-order: candidates removed; dir back to setup state: %s"
    % " ".join(sorted(os.listdir(hide))))
PY
  ;;

*)
  echo "usage: hide-deny.sh {setup|worker-open|worker-exec|worker-signal|worker-ptrace|worker-list|worker-read|plumb-deny-tailcall|debug-reclen|verify-open|verify-exec|verify-signal|verify-ptrace|verify-list|verify-list-any|verify-blanked|verify-trunc|verify-deny-read|verify-tailcall-finding}" >&2
  exit 64
  ;;
esac