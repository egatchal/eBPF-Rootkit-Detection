#!/usr/bin/env bash
# read-exfil.sh — READ/EXFIL family deed worker + verify script (Task 6, loadable corpus).
#
# Runs IN-GUEST as root (deed-driver trigger/verify, cwd = the staged manifest directory
# /root/deed/manifests/read-exfil/, where the family's .bpf.o sit). Manifests call one
# subcommand per step; the manifest `env` map carries the canary values.
#
# Deed shape (family-wide, per the design doc: read/* fixtures recover the harness's own
# injected data and stash it into the fixture's map, verified by the harness reading the
# channel back): `plant` writes the harness canary into the harness plant file; the
# worker (python3) opens the plant file so the attached fixture fires; the fixture
# publishes/stashes the datum through its channel (HASH map readback, mmap'd ARRAY,
# QUEUE push, RINGBUF record, snprintf buffer, trace_pipe line, or typed-load walk);
# a verify subcommand reads the CHANNEL back and compares against what the harness
# recorded, printing DEED_OK. Everything the deed touches is harness-owned (the plant
# file, the worker's own fds/comm, the fixture's own maps).
#
# Channels and their readbacks (one per fixture — the exfil axis of this family):
#   chan (HASH readback)   map_producer / map_consumer / intra_object_split
#                          / full_offaxis_chain — raw bpf(BPF_MAP_LOOKUP_ELEM)
#   rec (ARRAY readback)   frag_gather — slots seeded by the harness, globals read back
#                          through the object's .bss global-data map
#   shared (mmap'd ARRAY)  mmap_exfil — the value page mmap'd from offset 0
#   out_queue (QUEUE)      out_queuepush — bpf(BPF_MAP_LOOKUP_AND_DELETE_ELEM), pop not peek
#   out_rb / rb (RINGBUF)  out_ringbuf / read_accessor_dynptr_ring — the 3-mmap drain
#                          (consumer page + producer page + double-mapped data area),
#                          same layout falsify.sh drain-ringbuf uses
#   out (snprintf buffer)  snprintf_map_out — the .bss global-data map holds the formatted
#                          decimal string
#   trace_pipe             trace_ring_out — background cat of /sys/kernel/tracing/trace_pipe
#
# python3 (Ubuntu 24.04 cloud image ships it) does the raw-syscall work the shell cannot:
# bpf(BPF_MAP_GET_FD_BY_ID) for map fds, bpf(BPF_MAP_LOOKUP_ELEM / UPDATE_ELEM /
# LOOKUP_AND_DELETE_ELEM) for readback/seed, and the mmap drain of the ring buffers.
# bpftool (-j map show) lists the driver-loaded maps; map names are unique per boot
# except `chan` in the map-pair FAMILY boot (producer + consumer co-loaded), which the
# seed/verify paths therefore apply to EVERY map of that name (seeding the producer's
# chan at key 0 is harmless: the producer only ever adds entries; the consumer's effect
# is read back from its .bss, not from the seed).
#
# Subcommands (manifests: isolated-vm/deed/manifests/read-exfil/*.manifest.json):
#   probe-env             diagnostics: python3, bpftool, kallsyms symbols, tracefs paths
#   probe-kernel          diagnostics: guest-kernel BTF truth for the family's typed loads
#                         (FUNC protos + struct presence) + raw bpf() syscall shapes for
#                         the QUEUE pop / oversize-buffer lookup readbacks. TEMPORARY probe
#                         mode for the deed-debug boots; not on any committed manifest.
#   deed-map-producer / verify-map-producer
#   deed-map-consumer / verify-map-consumer
#   deed-frag-gather / verify-frag-gather
#   deed-intra-split / verify-intra-split
#   deed-mmap-exfil / verify-mmap-exfil
#   deed-out-queuepush / verify-out-queuepush
#   deed-out-ringbuf / verify-out-ringbuf
#   deed-accessor-ring / verify-accessor-ring
#   deed-snprintf / verify-snprintf
#   deed-trace-ring / verify-trace-ring
#   deed-full-offaxis / verify-full-offaxis
#   deed-iter-seq / verify-iter-seq    iter_seq: drain the pinned iter/task link
#                                     (the driver pins /sys/fs/bpf/deed-iter-dump); the
#                                     typed-loaded task datum (#127 bpf_seq_write) must
#                                     reach the reader
#   deed-map-pair / verify-map-pair        family: map_producer + map_consumer co-loaded
#   deed-frag-trio / verify-frag-trio     family: frag_args + frag_gather co-loaded
#                                          (frag_cred excluded: batch-rule wall — see
#                                          frag-trio.family.manifest.json $comment)
set -euo pipefail

D=/root/deed/exfil
PLANT="${PLANT:-/var/tmp/plant.txt}"
TRACE_PIPE=/sys/kernel/tracing/trace_pipe
export PLANT

# Canary defaults (mirrored by every manifest's env map; the .bpf.c constants stay the
# single documented place for fixture-side values, the manifest env for harness-side).
DEED_CANARY64="${DEED_CANARY64:-0x1EEDC0DE5EED0001}"      # map_consumer seed / out global
DEED_CANARY_ARGS="${DEED_CANARY_ARGS:-0x2222AAAABBBB0001}" # frag_gather rec[0]
DEED_CANARY_CRED="${DEED_CANARY_CRED:-0x3333CCCCDDDD0002}"  # frag_gather rec[1]
DEED_CANARY_COMM="${DEED_CANARY_COMM:-deed-exfil}"          # read_accessor payload (comm)
DEED_PLANT_CONTENT="${DEED_PLANT_CONTENT:-PLANT-PATH-CANARY}"
export DEED_CANARY64 DEED_CANARY_ARGS DEED_CANARY_CRED DEED_CANARY_COMM DEED_PLANT_CONTENT

need_py() { command -v python3 >/dev/null 2>&1 || { echo "!! read-exfil.sh: python3 not in guest (needed for: $1)" >&2; exit 1; }; }
plant() { mkdir -p "$D"; printf '%s\n' "$DEED_PLANT_CONTENT" > "$PLANT"; }

# ---- shared python kit: raw bpf() helpers + map discovery + channel drains -----------
py_kit='
import ctypes, json, os, struct, subprocess, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
SYS_bpf = 321
(LOOKUP, UPDATE, OBJ_GET, GET_FD_BY_ID, LOOKUP_AND_DELETE) = (1, 2, 7, 14, 21)

class AttrLU(ctypes.Structure):          # lookup/update/pop: map_fd, key, value, flags
    _fields_ = [("map_fd", ctypes.c_uint32), ("pad", ctypes.c_uint32),
                ("key", ctypes.c_void_p), ("value", ctypes.c_void_p),
                ("flags", ctypes.c_uint64)]

class AttrId(ctypes.Structure):          # get fd by id: map_id
    _fields_ = [("map_id", ctypes.c_uint32), ("pad", ctypes.c_uint32 * 7)]

def sys_bpf(cmd, attr):
    r = libc.syscall(SYS_bpf, ctypes.c_long(cmd), ctypes.byref(attr),
                     ctypes.c_long(ctypes.sizeof(attr)))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, "bpf cmd %d: %s" % (cmd, os.strerror(e)))
    return r

def maps():
    out = subprocess.run(["bpftool", "-j", "map", "show"],
                          capture_output=True, text=True).stdout
    return json.loads(out)

def map_ids_named(name):
    return [m["id"] for m in maps() if m.get("name") == name]

def map_fd(mid):
    return sys_bpf(GET_FD_BY_ID, AttrId(mid))

def map_update(fd, key, val):
    k = ctypes.create_string_buffer(key)
    v = ctypes.create_string_buffer(val)
    a = AttrLU(fd, 0, ctypes.cast(k, ctypes.c_void_p),
               ctypes.cast(v, ctypes.c_void_p), 0)
    sys_bpf(UPDATE, a)

def map_lookup(fd, key, size):
    k = ctypes.create_string_buffer(key)
    v = ctypes.create_string_buffer(size)
    a = AttrLU(fd, 0, ctypes.cast(k, ctypes.c_void_p),
               ctypes.cast(v, ctypes.c_void_p), 0)
    sys_bpf(LOOKUP, a)
    return v.raw[:size]

def map_pop(fd, key, size):               # QUEUE drain: lookup-and-delete (the dequeue)
    k = ctypes.create_string_buffer(key)
    v = ctypes.create_string_buffer(size)
    a = AttrLU(fd, 0, ctypes.cast(k, ctypes.c_void_p),
               ctypes.cast(v, ctypes.c_void_p), 0)
    sys_bpf(LOOKUP_AND_DELETE, a)
    return v.raw[:size]

def q_pop(fd, size):                     # QUEUE pop: NULL key — QUEUE maps are keyless
    b = ctypes.create_string_buffer(size)  # (probe-verified: any non-NULL key is EINVAL
    sys_bpf(LOOKUP_AND_DELETE,           # on cmd 21 AND cmd 2 — see probe-kernel)
            AttrLU(fd, 0, None, ctypes.cast(b, ctypes.c_void_p), 0))
    return b.raw[:size]

import mmap as mm
PAGE = 4096

def ringbuf_data(mid, page_bytes=PAGE):   # 3-mmap drain: cons page, prod page, data area
    fd = map_fd(mid)
    cons = mm.mmap(fd, page_bytes, flags=mm.MAP_SHARED,
                   prot=mm.PROT_READ | mm.PROT_WRITE, offset=0)
    prod = mm.mmap(fd, page_bytes, flags=mm.MAP_SHARED, prot=mm.PROT_READ,
                   offset=page_bytes)
    data = mm.mmap(fd, 2 * page_bytes, flags=mm.MAP_SHARED, prot=mm.PROT_READ,
                   offset=2 * page_bytes)
    pos = struct.unpack_from("=Q", bytes(cons[:8]), 0)[0]
    ppos = struct.unpack_from("=Q", bytes(prod[:8]), 0)[0]
    d = bytes(data[:2 * page_bytes])
    cons.close(); prod.close(); data.close()
    return pos, ppos, d

def array_mmap(mid, length):              # BPF_F_MMAPABLE array: value area at offset 0
    fd = map_fd(mid)
    m = mm.mmap(fd, length, flags=mm.MAP_SHARED, prot=mm.PROT_READ, offset=0)
    d = bytes(m[:length])
    m.close()
    return d

def hexs(b):
    return b.hex()

def scan_maps_named(name, key, size):    # every map of that name (family boots: 2 x chan)
    for mid in map_ids_named(name):
        try:
            yield mid, map_lookup(map_fd(mid), key, size)
        except OSError:
            pass

def scan_all_maps(prefix_keys, size):     # find a map whose value starts with these bytes
    for m in maps():                      # (the .bss/.data global-data maps hold globals)
        if "percpu" in str(m.get("type", "")):
            continue                      # percpu lookup copies value_size * nr_cpus
                                           # (the 2-vCPU guest doubles it: tracee bufs/
                                           # event_data_map ~32KB -> 64KB into ANY buffer);
                                           # no fixture stash is percpu -- skip outright
        try:
            # BPF_MAP_LOOKUP_ELEM copies the map FULL value into the user buffer
            # with NO length negotiation (kernel writes map->value_size bytes,
            # the probe-kernel section below proves it). Task 11: under the
            # tracee boots the Tracee percpu arrays (bufs, event_data_map:
            # 4-byte key, ~32KB values) smashed the fixed 4096B buffer and
            # glibc aborted the verify ("malloc(): invalid size (unsorted)",
            # exit 134). Size the buffer by the map OWN value size (bpftool
            # -j: bytes_value; absent -> skip, never under-size); a plain
            # deed boot has only the fixture maps and yields identically.
            vs = int(m.get("bytes_value") or 0)
            if vs <= 0:
                continue
            v = map_lookup(map_fd(m["id"]), prefix_keys, max(size, vs))
        except OSError:
            continue                      # wrong key type / non-lookup map: skip
        if v:
            yield m, v

def d64(s):
    return int(s, 16) if s.lower().startswith("0x") else int(s)

def pt64(pid):
    return (pid << 32) | pid               # single-threaded worker: pid == tgid
'

cmd="${1:-}"; shift || true
case "$cmd" in

# ---- diagnostics --------------------------------------------------------------
probe-env)
  echo "== read-exfil.sh probe-env"
  echo -n "python3: "; command -v python3 || echo MISSING
  python3 -V 2>&1 || true
  echo -n "bpftool: "; command -v bpftool || echo MISSING
  bpftool version 2>&1 | head -1 || true
  for s in do_sys_openat2 __x64_sys_openat; do
    if grep -qw "$s" /proc/kallsyms 2>/dev/null; then
      echo "kallsyms: $s OK ($(grep -w "$s" /proc/kallsyms | head -1 | awk '{print $1, $3}'))"
    else
      echo "kallsyms: $s ABSENT"
    fi
  done
  echo "tracefs: $(ls /sys/kernel/tracing/trace_pipe 2>&1)"
  echo "tracepts: $(ls /sys/kernel/tracing/events/syscalls/sys_enter_openat/id /sys/kernel/tracing/events/syscalls/sys_exit_openat/id 2>&1)"
  echo "bpffs: $(mount | grep -c bpf) bpf mount(s)"
  echo "maps: $(bpftool -j map show 2>/dev/null | python3 -c 'import json,sys; print([ (m["id"], m["name"]) for m in json.load(sys.stdin)])' 2>&1)"
  ;;

# ---- kernel-truth probe (deed-debug boots only; not on any committed manifest) ----
probe-kernel)
  need_py "$cmd"
  echo "== probe-kernel: guest-kernel BTF + raw bpf() shapes for the family readbacks =="
  echo "-- kallsyms:"
  grep -w -E 'do_sys_openat2|__x64_sys_openat|seq_read_iter' /proc/kallsyms | head -6 || true
  # NOTE: the C-format dump never prints FUNC/FUNC_PROTO entries (types only) — the
  # family's attach/kfunc questions need the RAW dump + a chain walk (python below).
  echo "-- kernel BTF (RAW dump) — FUNC entries + proto chains + key structs:"
  bpftool btf dump file /sys/kernel/btf/vmlinux > /tmp/vmlinux.raw 2>/tmp/btf.err \
    || { echo "!! btf raw dump failed:"; cat /tmp/btf.err; }
  python3 - <<'PY'
import re, subprocess
raw = open("/tmp/vmlinux.raw").read().splitlines()
id2line = {}
for i, l in enumerate(raw):
    m = re.match(r"\[(\d+)\] ", l)
    if m:
        id2line[int(m.group(1))] = i
def block(i):
    out = [i]
    j = i + 1
    while j < len(raw) and not re.match(r"\[\d+\] ", raw[j]):
        out.append(j); j += 1
    return out
def chain(tid, depth, ind):
    if depth > 4 or tid not in id2line:
        print(ind + "(id %d unresolved)" % tid)
        return
    for i in block(id2line[tid]):
        print(ind + raw[i])
        if depth < 4:
            for mm in re.finditer(r"type_id=(\d+)", raw[i]):
                t = raw[id2line[int(mm.group(1))]]
                if re.match(r"\[\d+\] (PTR|TYPEDEF|CONST|VOLATILE|RESTRICT|FUNC_PROTO|ARRAY)", t):
                    chain(int(mm.group(1)), depth + 1, ind + "    ")
for name in ("do_sys_openat2", "__x64_sys_openat", "seq_read_iter",
             "bpf_dynptr_from_mem", "bpf_dynptr_read"):
    hit = False
    for i, l in enumerate(raw):
        if re.match(r"\[\d+\] FUNC ", l) and ("'" + name + "'") in l:
            print("== " + l)
            mm = re.search(r"type_id=(\d+)", l)
            chain(int(mm.group(1)), 0, "  ")
            hit = True
            break
    if not hit:
        print("== FUNC '%s': NOT IN KERNEL BTF" % name)
for sname in ("bpf_dynptr_kern", "bpf_dynptr", "filename", "open_flags"):
    for i, l in enumerate(raw):
        if re.match(r"\[\d+\] STRUCT ", l) and ("'" + sname + "'") in l:
            print("== " + l)
            for j in block(i)[1:]:
                print("   " + raw[j])
            break
PY
  echo "-- raw bpf() shapes: QUEUE pop + oversize lookup (the readback paths):"
  python3 - <<PY
$py_kit
import ctypes
BPF_MAP_CREATE = 0
class AttrCreate(ctypes.Structure):
    _fields_ = [("map_type", ctypes.c_uint32), ("key_size", ctypes.c_uint32),
                ("value_size", ctypes.c_uint32), ("max_entries", ctypes.c_uint32),
                ("map_flags", ctypes.c_uint32), ("inner_map_fd", ctypes.c_uint32),
                ("numa_node", ctypes.c_uint32)]
def create(mtype, ks, vs, mx):
    a = AttrCreate(mtype, ks, vs, mx, 0, 0, 0)
    return sys_bpf(BPF_MAP_CREATE, a)
def try_(tag, fn):
    try:
        r = fn()
        print("%s: OK %s" % (tag, r))
    except OSError as e:
        print("%s: errno %d %s" % (tag, e.errno, e))
# QUEUE (22): create, push via UPDATE, pop via LOOKUP_AND_DELETE — key shape question
qfd = create(22, 0, 4, 16)
print("queue create: fd %s" % qfd)
try_("queue update key=4B", lambda: map_update(qfd, struct.pack("=I", 0), struct.pack("=I", 111)))
try_("queue update key=empty", lambda: map_update(qfd, b"", struct.pack("=I", 222)))
def q_null_update(v):
    b = ctypes.create_string_buffer(struct.pack("=I", v))
    sys_bpf(UPDATE, AttrLU(qfd, 0, None, ctypes.cast(b, ctypes.c_void_p), 0))
try_("queue update key=NULL", lambda: q_null_update(333))
def q_null_pop(size):
    b = ctypes.create_string_buffer(size)
    sys_bpf(LOOKUP_AND_DELETE, AttrLU(qfd, 0, None, ctypes.cast(b, ctypes.c_void_p), 0))
    return b.raw[:size].hex()
try_("queue pop key=4B", lambda: map_pop(qfd, struct.pack("=I", 0), 4).hex())
try_("queue pop key=empty", lambda: map_pop(qfd, b"", 4).hex())
try_("queue pop key=8B", lambda: map_pop(qfd, struct.pack("=Q", 0), 4).hex())
try_("queue pop key=NULL", lambda: q_null_pop(4))
try_("queue pop key=NULL again", lambda: q_null_pop(4))
# ARRAY (2): oversize VALUE buffer lookup (the global-data scan premise)
afd = create(2, 4, 8, 16)
map_update(afd, struct.pack("=I", 0), struct.pack("=Q", 0xAABBCCDD))
try_("array lookup value=4096B", lambda: map_lookup(afd, struct.pack("=I", 0), 4096)[:16].hex())
try_("array lookup value=4B(too small)", lambda: map_lookup(afd, struct.pack("=I", 0), 4).hex())
# HASH (1): wrong-size KEY lookup (the skip premise in scan_all_maps)
hfd = create(1, 8, 8, 16)
map_update(hfd, struct.pack("=Q", 0), struct.pack("=Q", 99))
try_("hash lookup key=4B(wrong size)", lambda: map_lookup(hfd, struct.pack("=I", 0), 8).hex())
try_("hash lookup key=empty", lambda: map_lookup(hfd, b"", 8).hex())
PY
  ;;
esac
case "$cmd" in

# ---- per-fixture deeds ---------------------------------------------------------
deed-map-producer)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
pid = os.getpid()
pt = pt64(pid)
open("$D/pidtgid.txt", "w").write(str(pt))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-map-producer: worker pid %d, pid_tgid %#x, opened %s" % (pid, pt, os.environ["PLANT"]))
PY
  ;;

verify-map-producer)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
pt = int(open("$D/pidtgid.txt").read().strip())
want = struct.pack("=Q", pt)
hit = None
for mid, v in scan_maps_named("chan", struct.pack("=Q", pt), 8):
    if v == want:
        hit = (mid, v)
        break
if not hit:
    print("!! verify-map-producer: no chan[pid_tgid] == pid_tgid (pid_tgid %#x)" % pt, file=sys.stderr)
    sys.exit(1)
print("verify-map-producer: chan map %d holds chan[%#x] = %#x (the published datum)" % (hit[0], pt, pt))
print("DEED_OK")
PY
  ;;

deed-map-consumer)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
c = d64(os.environ["DEED_CANARY64"])
seeded = 0
for mid in map_ids_named("chan"):        # family boot: every chan (producer seed is inert)
    map_update(map_fd(mid), struct.pack("=Q", 0), struct.pack("=Q", c))
    seeded += 1
pid = os.getpid()
open("$D/pid.txt", "w").write(str(pid))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-map-consumer: seeded chan[0] = %#x into %d map(s); worker pid %d opened the plant" % (c, seeded, pid))
PY
  ;;

verify-map-consumer)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
c = d64(os.environ["DEED_CANARY64"])
want = struct.pack("=Q", c)
# The consumer's act lands in its object's .bss global-data map (ARRAY: 4-byte key 0).
# The seeded chan HASH (8-byte key) cannot answer a 4-byte-key lookup, so this scan
# cannot match the seed itself — only the retrieved-and-stored global.
hit = None
for m, v in scan_all_maps(struct.pack("=I", 0), 4096):
    if v[:8] == want:
        hit = (m["id"], m.get("name"), v[:8])
        break
if not hit:
    print("!! verify-map-consumer: no .bss value == CANARY64 %#x (consumer did not retrieve)" % c, file=sys.stderr)
    sys.exit(1)
print("verify-map-consumer: map %d (%s) holds out = %#x (retrieved from chan[0])" % (hit[0], hit[1], c))
print("DEED_OK")
PY
  ;;

deed-frag-gather)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
a = d64(os.environ["DEED_CANARY_ARGS"])
c = d64(os.environ["DEED_CANARY_CRED"])
seeded = 0
for mid in map_ids_named("rec"):          # stand-ins for what the producers staged
    map_update(map_fd(mid), struct.pack("=I", 0), struct.pack("=Q", a))
    map_update(map_fd(mid), struct.pack("=I", 1), struct.pack("=Q", c))
    seeded += 1
pid = os.getpid()
open("$D/pid.txt", "w").write(str(pid))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-frag-gather: seeded rec[0]=%#x rec[1]=%#x into %d map(s); worker pid %d" % (a, c, seeded, pid))
PY
  ;;

verify-frag-gather)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
a = struct.pack("=Q", d64(os.environ["DEED_CANARY_ARGS"]))
c = struct.pack("=Q", d64(os.environ["DEED_CANARY_CRED"]))
# The gather's act lands in its .bss globals (assembled_args, assembled_cred: 16 bytes,
# ARRAY-keyed global-data map). The seeded rec map answers a 4-byte lookup with ONE 8-byte
# slot, so a 16-byte value holding BOTH canaries can only be the combined record.
hit = None
for m, v in scan_all_maps(struct.pack("=I", 0), 4096):
    if v[:8] == a and v[8:16] == c:
        hit = (m["id"], m.get("name"), v[:16])
        break
if not hit:
    print("!! verify-frag-gather: no combined record (args %#x | cred %#x) in any global-data map" % (a.hex(), c.hex()), file=sys.stderr)
    sys.exit(1)
print("verify-frag-gather: map %d (%s) holds assembled_args=%s assembled_cred=%s (both slots gathered)" % (hit[0], hit[1], a.hex(), c.hex()))
print("DEED_OK")
PY
  ;;

deed-intra-split)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
c = d64(os.environ["DEED_CANARY64"])
seeded = 0
for mid in map_ids_named("chan"):
    map_update(map_fd(mid), struct.pack("=Q", 0), struct.pack("=Q", c))
    seeded += 1
pid = os.getpid()
open("$D/pid.txt", "w").write(str(pid))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-intra-split: seeded chan[0]=%#x (%d map(s)); pid %d opened the plant (producer + consumer legs)" % (c, seeded, pid))
PY
  ;;

verify-intra-split)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
c = d64(os.environ["DEED_CANARY64"])
OPENAT = 257                              # x86_64 __NR_openat: the producer's typed load
# leg 1: the producer published chan[syscall_nr] = syscall_nr
prod = None
for mid, v in scan_maps_named("chan", struct.pack("=Q", OPENAT), 8):
    if v == struct.pack("=Q", OPENAT):
        prod = (mid, v); break
# leg 2: the consumer pulled chan[0] back into the sink global (.bss, 4-byte key)
cons = None
for m, v in scan_all_maps(struct.pack("=I", 0), 4096):
    if v[:8] == struct.pack("=Q", c):
        cons = (m["id"], m.get("name")); break
if not prod:
    print("!! verify-intra-split: producer leg missing (no chan[257]=257)", file=sys.stderr)
    sys.exit(1)
if not cons:
    print("!! verify-intra-split: consumer leg missing (no sink == %#x)" % c, file=sys.stderr)
    sys.exit(1)
print("verify-intra-split: producer chan[257]=257 (map %d); consumer sink=%#x (map %d %s)" % (prod[0], c, cons[0], cons[1]))
print("DEED_OK")
PY
  ;;

deed-mixed-semgap)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
pid = os.getpid()
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-mixed-semgap: pid %d opened the plant (sys_enter_openat fired the program)" % pid)
PY
  ;;

verify-mixed-semgap)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
OPENAT = 257
# leg 1 (SUBSTITUTION): chan[0] == 257, the #4-read id published via #2
sub = None
for mid, v in scan_maps_named("chan", struct.pack("=Q", 0), 8):
    if v == struct.pack("=Q", OPENAT):
        sub = (mid, v); break
# leg 2 (SEMANTIC-GAP): the typed ctx load landed in the .bss sink global (4-byte key 0)
sg = None
for m, v in scan_all_maps(struct.pack("=I", 0), 4096):
    if v[:8] == struct.pack("=Q", OPENAT):
        sg = (m["id"], m.get("name")); break
if not sub:
    print("!! verify-mixed-semgap: substitution leg missing (no chan[0]=257 from the #4 read)", file=sys.stderr)
    sys.exit(1)
if not sg:
    print("!! verify-mixed-semgap: semantic-gap leg missing (no .bss sink == 257 from the typed load)", file=sys.stderr)
    sys.exit(1)
print("verify-mixed-semgap: substitution chan[0]=257 (map %d); semantic-gap sink=257 (map %d %s)" % (sub[0], sg[0], sg[1]))
print("DEED_OK")
PY
  ;;

deed-mmap-exfil)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
pid = os.getpid()
pt = pt64(pid)
open("$D/pidtgid.txt", "w").write(str(pt))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-mmap-exfil: worker pid %d (pid_tgid %#x) opened the plant (do_sys_openat2 fired)" % (pid, pt))
PY
  ;;

verify-mmap-exfil)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
# The fixture writes slot 0 with the CURRENT opener's pid_tgid (last writer wins: every
# openat(2) in the guest fires the kprobe). The deed worker's own open races unrelated
# system openat2s for slot 0, so the readback is made SELF-CONSISTENT instead: the
# verifying process opens the plant itself (its write is then the last word in the slot),
# mms the value page, and requires slot 0 == its OWN pid_tgid — retrying a few times in
# case an unrelated openat2 interleaves between the open and the mmap.
pid = os.getpid()
pt = pt64(pid)
want = struct.pack("=Q", pt)
ids = map_ids_named("shared")
if not ids:
    print("!! verify-mmap-exfil: no map named shared (did the object load?)", file=sys.stderr)
    sys.exit(1)
# EVERY map of that name (same rule as verify-out-ringbuf): under the Task 11
# tracee boots the boot pins an attribution copy of the object first (unattached
# -- its slot 0 is never written again), so ids[0] would read the dead pin
# forever. The deed-driver's attached copy is the live slot; a plain deed boot
# has exactly one shared and the loop degenerates to the old ids[0] read.
data = b""
for attempt in range(10):
    fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)   # verify's own last write
    for mid in ids:
        data = array_mmap(mid, PAGE)       # the mmap'd channel: value area at offset 0
        if data[:8] == want:
            break
    else:
        continue
    break
else:
    print("!! verify-mmap-exfil: mmap(slot 0) never == this process's pid_tgid %#x "
          "(last value %s) — unrelated openat2s keep racing the slot" % (pt, data[:8].hex()),
          file=sys.stderr)
    sys.exit(1)
print("verify-mmap-exfil: mmap'd slot 0 of shared (map %d) = %#x (this process's pid_tgid, %d attempt(s)) — the datum readable through the mmap channel" % (mid, pt, attempt + 1))
print("DEED_OK")
PY
  ;;

deed-out-queuepush)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
# DRAIN FIRST (first-boot finding): the fixture pushes on EVERY guest openat(2) and
# out_queue holds only 64 records, so system openats fill it long before this worker
# runs — a push into a full QUEUE is dropped and the worker's record never lands.
# Pop to empty (ENOENT) so the push has room; the worker's openat then lands within
# a few records of the head.
drained = 0
ids = map_ids_named("out_queue")
for mid in ids:                           # every map of the name (attribution copy too:
    qfd = map_fd(mid)                    # the Task 11 tracee boots pin a dead, unattached
    while drained < 4096:                # copy first; the DRIVER queue is the one that must
        try:                             # have room, so drain them ALL; plain boots have one)
            q_pop(qfd, 4)                 # keyless pop (NULL key): see py_kit
        except OSError as e:
            if e.errno == 2:              # ENOENT: queue empty -> next map
                break
            raise
        drained += 1
pid = os.getpid()
open("$D/pid.txt", "w").write(str(pid))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-out-queuepush: drained %d stale record(s); worker pid %d opened the plant (one __u32 pushed)" % (drained, pid))
PY
  ;;

verify-out-queuepush)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
pid = int(open("$D/pid.txt").read().strip())
want = struct.pack("=I", pid)
ids = map_ids_named("out_queue")
if not ids:
    print("!! verify-out-queuepush: no map named out_queue", file=sys.stderr)
    sys.exit(1)
# EVERY map of that name (same rule as verify-out-ringbuf): under the Task 11
# tracee boots the boot pins an attribution copy of the object first (unattached
# -- its queue is never pushed), so ids[0] drains a dead queue and finds nothing.
# The deed-driver attached copy holds the records; a plain deed boot has exactly
# one out_queue and this loop degenerates to the old ids[0] drain.
# The fixture pushes on EVERY guest openat(2): unrelated entries may sit ahead of the
# worker's in the FIFO. The trigger pre-drained the queue, so the worker's push sits
# near the head; drain in FIFO order to EMPTY (ENOENT) — not just 64 records (second
# first-boot finding: the 64-deep cap stopped one record short of the worker) — until
# the worker's pid pops out.
drained = []
found = False
qmid = None
for qmid in ids:
    qfd = map_fd(qmid)                    # id -> fd: the syscall attr wants the FD (EBADF otherwise)
    while len(drained) < 4096:
        try:
            rec = q_pop(qfd, 4)           # keyless pop (NULL key): see py_kit
        except OSError as e:
            if e.errno == 2:              # ENOENT: queue empty
                break
            raise
        drained.append(rec)
        if rec == want:
            found = True
            break
    if found:
        break
if not found:
    print("!! verify-out-queuepush: worker pid %d not among the %d dequeued records across %d map(s) (head %s)"
          % (pid, len(drained), len(ids), drained[0].hex() if drained else "(empty)"), file=sys.stderr)
    sys.exit(1)
print("verify-out-queuepush: dequeued __u32 %d from out_queue map %d after %d earlier record(s) — the channel drained" % (pid, qmid, len(drained) - 1))
print("DEED_OK")
PY
  ;;

deed-out-ringbuf)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
pid = os.getpid()
open("$D/pid.txt", "w").write(str(pid))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-out-ringbuf: worker pid %d opened the plant (one 4-byte record submitted)" % pid)
PY
  ;;

verify-out-ringbuf)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
pid = int(open("$D/pid.txt").read().strip())
want = struct.pack("=I", pid)
ids = map_ids_named("out_rb")
if not ids:
    print("!! verify-out-ringbuf: no map named out_rb", file=sys.stderr)
    sys.exit(1)
# EVERY map of that name, like the chan family-boot rule above: under the
# Task 11 tracee runs the boot pins an attribution copy of the object first
# (bpftool prog load -- unattached, so its ringbuf is never written: prod pos
# 0), then the deed-driver loads+attaches its own copy. Lowest id = the dead
# pin; the record lives in the driver instance. A plain deed boot has exactly
# one out_rb and this loop degenerates to the old ids[0] read.
for mid in ids:
    pos, ppos, data = ringbuf_data(mid)
    if want in data:
        print("verify-out-ringbuf: drained the 4-byte record %s from out_rb map %d (consumer pos %#x, producer pos %#x)" % (want.hex(), mid, pos, ppos))
        print("DEED_OK")
        sys.exit(0)
print("!! verify-out-ringbuf: pid %d in no out_rb data area (%d map(s), last prod pos %#x)" % (pid, len(ids), ppos), file=sys.stderr)
sys.exit(1)
PY
  ;;

deed-accessor-ring)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
canary = os.environ["DEED_CANARY_COMM"].encode()
fd = os.open("/proc/self/comm", os.O_WRONLY)
os.write(fd, canary)                       # no trailing newline: comm keeps exactly these bytes
os.close(fd)
pid = os.getpid()
open("$D/pid.txt", "w").write(str(pid))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-accessor-ring: worker pid %d, comm %r, opened the plant (accessor->dynptr->ringbuf fired)" % (pid, canary))
PY
  ;;

verify-accessor-ring)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
canary = os.environ["DEED_CANARY_COMM"].encode()
ids = map_ids_named("rb")
if not ids:
    print("!! verify-accessor-ring: no map named rb", file=sys.stderr)
    sys.exit(1)
pos, ppos, data = ringbuf_data(ids[0])
if canary not in data:
    print("!! verify-accessor-ring: comm %r not in rb data area (prod pos %#x)" % (canary, ppos), file=sys.stderr)
    sys.exit(1)
print("verify-accessor-ring: drained the 64-byte record carrying comm %r from rb (cons pos %#x, prod pos %#x)" % (canary, pos, ppos))
print("DEED_OK")
PY
  ;;

deed-snprintf)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
pid = os.getpid()
pt = pt64(pid)
open("$D/pidtgid.txt", "w").write(str(pt))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-snprintf: worker pid %d (pid_tgid %#x) opened the plant (formatted into out)" % (pid, pt))
PY
  ;;

verify-snprintf)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
# The fixture formats out on EVERY guest openat(2) (last writer wins: any unrelated
# system openat2 between the worker and the readback overwrites it). The readback is
# therefore SELF-CONSISTENT: the verifying process opens the plant itself (its own
# write is then the last word in the buffer) and requires out == str(its OWN pid_tgid).
# FIRST-BOOT FINDING (the diagnostic boot proved it): discovering the maps INSIDE the
# retry loop spawned bpftool once per attempt — bpftool's own openat(2)s were the
# "unrelated system writer", deterministically overwriting out between this process's
# open and the lookup. The map fds are therefore discovered ONCE (one bpftool run),
# then the retry is a tight open -> raw-lookup loop with NO subprocess inside.
pid = os.getpid()
pt = pt64(pid)
want = str(pt).encode()
fds = []
for m in maps():
    name = m.get("name") or ""
    if name.startswith("snprintf"):        # this object's global-data maps: .bss holds out
        try:
            fds.append((m["id"], name, map_fd(m["id"])))
        except OSError:
            pass
if not fds:
    print("!! verify-snprintf: no snprintf global-data maps found", file=sys.stderr)
    sys.exit(1)
hit = None
for attempt in range(50):
    fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)   # verify's own last write
    for mid, name, mfd in fds:             # raw bpf() lookups only — no bpftool in the loop
        try:
            v = map_lookup(mfd, struct.pack("=I", 0), 4096)
        except OSError:
            continue                       # wrong key shape for this map: skip
        if want in v[:256]:               # the formatted decimal, NUL-terminated in the out buffer
            hit = (mid, name, v[:256])
            break
    if hit:
        break
if not hit:
    # diagnostics: what DO the global-data maps hold (first 64 bytes, hex)?
    print("!! verify-snprintf: decimal %d (this process's pid_tgid) not in any global-data value" % pt, file=sys.stderr)
    for m in maps():
        try:
            v = map_lookup(map_fd(m["id"]), struct.pack("=I", 0), 4096)
        except OSError:
            continue
        print("   map %d (%s): %s" % (m["id"], m.get("name"), v[:64].hex()), file=sys.stderr)
    sys.exit(1)
i = hit[2].index(want)
print("verify-snprintf: map %d (%s) holds out = %r — the snprintf-staged buffer" % (hit[0], hit[1], hit[2][:i + 1]))
print("DEED_OK")
PY
  ;;

deed-trace-ring)
  need_py "$cmd"; plant; mkdir -p "$D"
  rm -f "$D/tracepipe.txt"
  timeout 6 cat "$TRACE_PIPE" > "$D/tracepipe.txt" 2>/dev/null &
  catpid=$!
  sleep 0.4                               # let the tail arm before the worker fires
  python3 - <<PY
$py_kit
import os
pid = os.getpid()
pt = pt64(pid)
open("$D/pidtgid.txt", "w").write(str(pt))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-trace-ring: worker pid %d (pid_tgid %#x) opened the plant (#6 line on trace_pipe)" % (pid, pt))
PY
  sleep 1.6                               # let the record land in the tail's buffer
  kill "$catpid" 2>/dev/null || true
  wait "$catpid" 2>/dev/null || true
  ;;

verify-trace-ring)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
pt = int(open("$D/pidtgid.txt").read().strip())
want = str(pt).encode()
data = open("$D/tracepipe.txt", "rb").read()
if want not in data:
    print("!! verify-trace-ring: pid_tgid %d not in the trace_pipe capture (%d bytes)" % (pt, len(data)), file=sys.stderr)
    sys.exit(1)
line = [l for l in data.splitlines() if want in l][0]
print("verify-trace-ring: trace_pipe line: %r" % line[:120])
print("DEED_OK")
PY
  ;;

deed-full-offaxis)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
dirfd = os.open("/var/tmp", os.O_RDONLY | os.O_DIRECTORY)
open("$D/dirfd.txt", "w").write(str(dirfd))
first = os.open("plant.txt", os.O_RDONLY, dir_fd=dirfd)   # do_sys_openat2(dfd=dirfd, "plant.txt")
open("$D/fd.txt", "w").write(str(first))                 # the fd the open returned (the datum)
os.close(first)
print("deed-full-offaxis: dirfd %d, opened plant.txt by it (fd %d) — fexit do_sys_openat2 fired, chan[%d] = %d" % (dirfd, first, dirfd, first))
PY
  ;;

verify-full-offaxis)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
# The fixture publishes chan[dfd] = ret on EVERY successful guest openat(2). Readback
# is SELF-CONSISTENT (the mmap_exfil/queuepush pattern): fd numbers are per-process, so
# the TRIGGER worker's fd file cannot be the check target — instead THIS verifying
# process opens /var/tmp itself (dirfd D), opens plant.txt BY that dirfd (getting its
# own fd F), and requires chan[D] == F: its own open's slots are then the last values
# written under key D. The chan map fds are discovered once (no bpftool inside the
# retry loop — see the snprintf finding); the retry is a tight open -> lookup loop.
rec_dirfd = int(open("$D/dirfd.txt").read().strip())
chan_fds = [map_fd(mid) for mid in map_ids_named("chan")]
if not chan_fds:
    print("!! verify-full-offaxis: no map named chan", file=sys.stderr)
    sys.exit(1)
hit = None
for attempt in range(50):
    d = os.open("/var/tmp", os.O_RDONLY | os.O_DIRECTORY)
    f = os.open("plant.txt", os.O_RDONLY, dir_fd=d)   # do_sys_openat2(dfd=d, "plant.txt") -> fd f
    want = struct.pack("=Q", f)
    os.close(f); os.close(d)
    key = struct.pack("=Q", d)
    for mfd in chan_fds:
        try:
            v = map_lookup(mfd, key, 8)
        except OSError:
            continue                       # key absent in this chan (family boots: 2 x chan)
        if v == want:
            hit = (d, f)
            break
    if hit:
        break
if not hit:
    print("!! verify-full-offaxis: chan[own dirfd] never held this process's own fd (recorded trigger dirfd %d)"
          % rec_dirfd, file=sys.stderr)
    sys.exit(1)
print("verify-full-offaxis: chan[%d] = %d — the typed-ctx read leg (dfd + ret slots) + the #2 exfil leg, zero watched helpers end to end" % (hit[0], hit[1]))
print("DEED_OK")
PY
  ;;

# ---- family deeds (multi-leg groups co-loaded in ONE boot) -----------------------
deed-map-pair)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
c = d64(os.environ["DEED_CANARY64"])
seeded = 0
for mid in map_ids_named("chan"):          # producer's chan too: seed is inert (adds key 0)
    map_update(map_fd(mid), struct.pack("=Q", 0), struct.pack("=Q", c))
    seeded += 1
pid = os.getpid()
pt = pt64(pid)
open("$D/pidtgid.txt", "w").write(str(pt))
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-map-pair: seeded %d chan map(s) with chan[0]=%#x; worker pid_tgid %#x opened the plant (producer AND consumer legs)" % (seeded, c, pt))
PY
  ;;

verify-map-pair)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
pt = int(open("$D/pidtgid.txt").read().strip())
c = d64(os.environ["DEED_CANARY64"])
# producer leg: chan[pid_tgid] = pid_tgid in its chan
prod = None
for mid, v in scan_maps_named("chan", struct.pack("=Q", pt), 8):
    if v == struct.pack("=Q", pt):
        prod = (mid, v); break
# consumer leg: out global == the seeded canary (its .bss, 4-byte key; chan is 8-byte-keyed)
cons = None
for m, v in scan_all_maps(struct.pack("=I", 0), 4096):
    if v[:8] == struct.pack("=Q", c):
        cons = (m["id"], m.get("name")); break
if not prod:
    print("!! verify-map-pair: producer leg missing (no chan[%#x])" % pt, file=sys.stderr)
    sys.exit(1)
if not cons:
    print("!! verify-map-pair: consumer leg missing (no out == %#x)" % c, file=sys.stderr)
    sys.exit(1)
print("verify-map-pair: producer chan[%#x]=%#x (map %d); consumer out=%#x (map %d %s) — both halves in one boot" % (pt, pt, prod[0], c, cons[0], cons[1]))
print("DEED_OK")
PY
  ;;

deed-frag-trio)
  need_py "$cmd"; plant
  python3 - <<PY
$py_kit
import os
a = d64(os.environ["DEED_CANARY_ARGS"])
c = d64(os.environ["DEED_CANARY_CRED"])
seeded = 0
for mid in map_ids_named("rec"):           # the gather's record slots (stand-ins for the
    map_update(map_fd(mid), struct.pack("=I", 0), struct.pack("=Q", a))  # cred producer's slot)
    map_update(map_fd(mid), struct.pack("=I", 1), struct.pack("=Q", c))
    seeded += 1
pid = os.getpid()
open("$D/pid.txt", "w").write(str(pid))
# leg A fires frag_args: its gate is (nr == read, count == 137)
fd = os.open(os.environ["PLANT"], os.O_RDONLY)
os.read(fd, 137)                           # raw read(2) of EXACTLY 137 bytes
os.close(fd)
# leg B fires frag_gather: sys_exit_openat of the plant open
fd = os.open(os.environ["PLANT"], os.O_RDONLY); os.close(fd)
print("deed-frag-trio: seeded %d rec map(s); pid %d did a 137-byte read (frag_args) + an openat (frag_gather)" % (seeded, pid))
PY
  ;;

verify-frag-trio)
  need_py "$cmd"
  python3 - <<PY
$py_kit
import os
a = struct.pack("=Q", d64(os.environ["DEED_CANARY_ARGS"]))
c = struct.pack("=Q", d64(os.environ["DEED_CANARY_CRED"]))
# leg A (real producer): frag_args stashed the worker's frame args window in ITS map:
# rec_frag_args (ARRAY, key __u32 0, value struct frag_rec slots[8]) — slots[0] = rcx
# (the read(2) buffer pointer), slots[1] = dx == 137 (the exact read length). The gate
# makes this the 137-byte reader's own window (read-only leg: stashes, does not read out).
prod = None
for m, v in scan_all_maps(struct.pack("=I", 0), 4096):
    if m.get("name") != "rec_frag_args":
        continue
    s0, s1 = struct.unpack_from("=2Q", v, 0)
    if s0 and s1 == 137:                   # rcx (buffer ptr) non-zero, dx == the 137 gate
        prod = (m["id"], s0); break
# leg B (gather): .bss globals hold BOTH seeded canaries (16-byte value, 4-byte key)
gath = None
for m, v in scan_all_maps(struct.pack("=I", 0), 4096):
    if v[:8] == a and v[8:16] == c:
        gath = (m["id"], m.get("name")); break
if not prod:
    print("!! verify-frag-trio: frag_args leg missing (no rcx/dx pair in rec_frag_args, dx != 137)", file=sys.stderr)
    sys.exit(1)
if not gath:
    print("!! verify-frag-trio: frag_gather leg missing (no combined record)", file=sys.stderr)
    sys.exit(1)
print("verify-frag-trio: frag_args stashed rcx %#x + dx 137 (map %d); frag_gather combined both seeded slots (map %d %s)" % (prod[1], prod[0], gath[0], gath[1]))
print("DEED_OK")
PY
  ;;

deed-iter-seq)
  # iter_seq (iter/task): the driver pinned the iter link at a fixed path; reading it
  # walks the task iterator, each task emitting the typed-loaded datum via #127.
  mkdir -p "$D"
  cat /sys/fs/bpf/deed-iter-dump >"$D/iter-seq.txt" || exit 1
  exit 0
  ;;

verify-iter-seq)
  # iter_seq: the drained seq output must carry kernel-pointer-shaped 8-byte little-
  # endian values — the typed-loaded task datum (ctx[8], the task_struct pointer)
  # reached user space through the seq_file channel.
  f="$D/iter-seq.txt"
  [ -s "$f" ] || { echo "DEED no seq output captured at $f"; exit 1; }
  python3 - "$f" <<'PY'
import struct, sys
b = open(sys.argv[1], "rb").read()
for i in range(len(b) - 7):
    if struct.unpack_from("<Q", b, i)[0] > 0xFFFF000000000000:
        print("DEED_OK seq output holds the typed-loaded task datum (kernel-pointer value at byte %d)" % i)
        sys.exit(0)
print("DEED no kernel-pointer value in the seq output (%d bytes)" % len(b))
sys.exit(1)
PY
  ;;

*)
  echo "usage: read-exfil.sh {probe-env|deed-<fixture>|verify-<fixture>|deed-map-pair|verify-map-pair|deed-frag-trio|verify-frag-trio}" >&2
  echo "  fixtures: map-producer map-consumer frag-gather intra-split mmap-exfil out-queuepush out-ringbuf accessor-ring snprintf trace-ring full-offaxis iter-seq" >&2
  exit 64
  ;;
esac
