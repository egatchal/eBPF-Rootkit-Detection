#!/bin/sh
# read-syscall-args.sh — family trigger/verify worker for the read/syscall-args deeds
# (loadable corpus, Task 4). Runs IN-GUEST as root via the deed-driver (/bin/sh -c).
#
# Modes:
#   deed    create the plant file, set the comm canary, optionally seed the tailcall
#           prog-array, run an openat storm (open, close, open — entry hooks fire on
#           the opens, the close hook fires between them, exit hooks fire after each),
#           dwell (backgrounded — dash would otherwise exec-optimize the foreground
#           sleep INTO this process and its exec-open would clobber this tgid's exfil
#           row), then re-open the plant LAST so the opener's final recorded pathname
#           is the plant path.
#   verify   retry-loop `bpftool map dump name $DEED_MAP` and grep for $DEED_GREP;
#           prints DEED_OK on the first hit.
#
# Environment (set by the manifest env map):
#   DEED_PLANT_PATH     plant file the openats hit          (default /var/tmp/plant.txt)
#   DEED_PLANT_CONTENT  plant file content                  (default PLANT-PATH-CANARY)
#   DEED_COMM_CANARY    opener comm (<= 15 chars)           (default deed-rsa)
#   DEED_MAP            exfil map name for verify           (required for verify)
#   DEED_GREP           POSIX ERE matched against the map dump (required for verify)
#   DEED_SEED            1 = seed the prog-array before the openat storm (tailcall pair)
#   DEED_PROG_ARRAY     prog-array map name                  (default tail_progs)
#   DEED_SEED_PROG      program name to install into slot 0 (default payload)
#   DEED_DWELL          seconds to keep the opener alive    (default 1)
#   DEED_TRIES          verify retry iterations             (default 40)
set -u

mode=${1:-}
PLANT=${DEED_PLANT_PATH:-/var/tmp/plant.txt}
CONTENT=${DEED_PLANT_CONTENT:-PLANT-PATH-CANARY}
COMM=${DEED_COMM_CANARY:-deed-rsa}
DWELL=${DEED_DWELL:-1}

say_err() { echo "read-syscall-args[$mode]: $*" >&2; }

# Task 11 (tracee boots): the boot pins an attribution copy of the fixture
# object first (bpftool prog load -- unattached), so TWO maps and TWO programs
# answer to the same name and `bpftool map pin name X` / `bpftool prog pin
# name X` die with "several maps match this handle". The deed-driver
# loads+attaches its own copy AFTER that, so the HIGHEST id is the live,
# attached instance. A plain deed boot has exactly one map/prog of the name;
# max() is that one (no behavior change).
bpf_id_of() {  # bpf_id_of map|prog <name> -> prints the id (exit 1 if none)
  local kind="$1" name="$2"
  bpftool -j "$kind" show 2>/dev/null | python3 -c '
import json, sys
ids = [m["id"] for m in json.load(sys.stdin) if m.get("name") == sys.argv[1]]
sys.exit(1) if not ids else print(max(ids))' "$name"
}

case "$mode" in
deed)
    mkdir -p "$(dirname "$PLANT")" || exit 1
    printf '%s\n' "$CONTENT" > "$PLANT" || { say_err "cannot write $PLANT"; exit 1; }

    # comm canary: the walk legs that read a kernel-side string (relay_c) read THIS
    # task's comm, so the verify can grep for it. printf '%s' — NO trailing newline:
    # the kernel stores what is written verbatim, and the read_chain gate compares
    # exact bytes (deed-rsa\0), so echo's \n would never match.
    printf '%s' "$COMM" > /proc/self/comm 2>/dev/null || say_err "comm set failed (non-fatal)"

    # optional: install the tail-call target into the dispatcher's prog-array
    # (the driver never populates prog arrays; the trigger runs as root and can).
    # Same plumbing as the committed falsify family: bpftool cannot write a
    # prog-array value (its value syntax carries bytes, but the PROG_ARRAY value
    # is the target program FD in the bpf(BPF_MAP_UPDATE_ELEM) ABI), so pin the
    # driver-loaded map + payload program and update via the raw bpf syscall.
    if [ "${DEED_SEED:-0}" = "1" ]; then
        arr=${DEED_PROG_ARRAY:-tail_progs}
        tgt=${DEED_SEED_PROG:-payload}
        command -v python3 >/dev/null 2>&1 \
            || { say_err "seed: python3 not in guest (needed for the bpf syscall)"; exit 1; }
        PIN_JT=/sys/fs/bpf/deed-rsa-jt
        PIN_PL=/sys/fs/bpf/deed-rsa-pl
        rm -f "$PIN_JT" "$PIN_PL"
        jt_id=$(bpf_id_of map "$arr") \
            || { say_err "seed: cannot resolve map '$arr' (not driver-loaded?)"; exit 1; }
        pl_id=$(bpf_id_of prog "$tgt") \
            || { say_err "seed: cannot resolve prog '$tgt' (not driver-loaded?)"; exit 1; }
        bpftool map pin id "$jt_id" "$PIN_JT" \
            || { say_err "seed: cannot pin map '$arr' (id $jt_id)"; exit 1; }
        bpftool prog pin id "$pl_id" "$PIN_PL" \
            || { say_err "seed: cannot pin prog '$tgt' (id $pl_id)"; exit 1; }
        DEED_PIN_JT="$PIN_JT" DEED_PIN_PL="$PIN_PL" python3 - <<'PYSEED' || exit 1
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
        print("seed: bpf(BPF_OBJ_GET %s) errno %d" % (path, ctypes.get_errno()), file=sys.stderr)
        sys.exit(1)
    return r

class Upd(ctypes.Structure):
    _fields_ = [("map_fd", ctypes.c_uint32), ("_pad", ctypes.c_uint32),
                ("key", ctypes.c_void_p), ("value", ctypes.c_void_p),
                ("flags", ctypes.c_uint64)]

fdm = obj_get(os.environ["DEED_PIN_JT"])
fdp = obj_get(os.environ["DEED_PIN_PL"])
k = ctypes.create_string_buffer(struct.pack("<I", 0))          # slot 0
v = ctypes.create_string_buffer(struct.pack("<I", fdp))        # payload prog FD
a = Upd(fdm, 0, ctypes.cast(k, ctypes.c_void_p), ctypes.cast(v, ctypes.c_void_p), 0)
r = libc.syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, ctypes.byref(a), ctypes.sizeof(Upd))
if r != 0:
    print("seed: bpf(BPF_MAP_UPDATE_ELEM) errno %d" % ctypes.get_errno(), file=sys.stderr)
    sys.exit(1)
print("seed: payload fd %d -> %s[0] (map fd %d)" % (fdp, os.environ["DEED_PIN_JT"], fdm), file=sys.stderr)
PYSEED
        rm -f "$PIN_JT" "$PIN_PL"
    fi

    # openat storm: entry hooks fire on each open, the close hook fires between,
    # exit hooks fire after each open. x2 so every attach ordering is exercised.
    i=0
    while [ "$i" -lt 2 ]; do
        exec 3<"$PLANT"
        exec 3<&-
        exec 3<"$PLANT"
        exec 3<&-
        i=$((i + 1))
    done

    # keep this task (and its mm/comm) alive while async callbacks and return
    # probes fire, so every leg reads live kernel-side state. BACKGROUNDED:
    # /bin/sh (dash) exec-optimizes a foreground external command — it replaces
    # itself with /usr/bin/sleep in this very process (deed-observed: the
    # family dump held row tgid->/usr/bin/sleep), and that exec-open's pathname
    # lookup (getname) would then overwrite this tgid's exfil row in every
    # per-tgid map.
    sleep "$DWELL" &
    wait

    # final plant open: this tgid's LAST recorded pathname is the plant path,
    # so no later exec-open can clobber the exfil row the verify greps for.
    exec 3<"$PLANT"
    exec 3<&-
    exit 0
    ;;
verify)
    map=${DEED_MAP:-}
    grep_re=${DEED_GREP:-}
    if [ -z "$map" ] || [ -z "$grep_re" ]; then
        say_err "verify: DEED_MAP and DEED_GREP must be set"
        exit 1
    fi
    mid=$(bpf_id_of map "$map") || { say_err "verify: no map named '$map'"; exit 1; }
    i=0
    tries=${DEED_TRIES:-40}
    while [ "$i" -lt "$tries" ]; do
        if bpftool map dump id "$mid" 2>/dev/null | grep -qE "$grep_re"; then
            echo DEED_OK
            exit 0
        fi
        i=$((i + 1))
        sleep 0.3
    done
    say_err "verify MISS: map=$map (id $mid) grep=$grep_re"
    bpftool map dump id "$mid" >&2 2>/dev/null
    exit 1
    ;;
*)
    say_err "usage: $0 deed|verify"
    exit 64
    ;;
esac
