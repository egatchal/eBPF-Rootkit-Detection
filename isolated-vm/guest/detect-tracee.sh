#!/bin/bash
# In-guest Tracee behavioral detector. Runs as root in the disposable guest.
# Input : data ISO (label DETDATA) with tracee/ (binary + signatures/) and the eBPF *.o
# Output: /var/tmp/out/tracee-verdict.txt
#   SIGNATURE_TRIPPED: yes|no   (a Tracee signature/anti-rootkit (name:symbol) pair fired BEYOND the
#                                at-rest BASELINE_NOISE pairs; raw security_bpf alone is NOT a signature -> no)
#   POSITIVE_CONTROL: pass|fail (a harmless modprobe must trip kernel_module_loading, else ERROR)
#   EXCLUDED_SIGS / BASELINE_NOISE recorded; any ERROR verdict has no SIGNATURE_TRIPPED line.
# Full events.json + tracee.err are returned alongside the verdict.
out=/var/tmp/out/tracee-verdict.txt
mkdir -p /var/tmp/out /mnt/data /root/t
fail() { echo "ERROR: $*" | tee "$out"; exit "${2:-2}"; }

dev=$(blkid -t LABEL=DETDATA -o device | head -1)
[ -n "$dev" ] || fail "no DETDATA data disk"
mount -o ro "$dev" /mnt/data || fail "mount $dev failed"
cp -r /mnt/data/tracee/. /root/t/ && chmod +x /root/t/tracee || fail "copy tracee failed"
obj=$(ls /mnt/data/*.o 2>/dev/null | head -1)
[ -n "$obj" ] || fail "no .o on data disk"
cp "$obj" /root/obj.o; obj=/root/obj.o
[ -f /sys/kernel/btf/vmlinux ] || fail "no kernel BTF"
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
mountpoint -q /sys/kernel/debug || mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null
[ -f /etc/os-release-host ] || cp /etc/os-release /etc/os-release-host 2>/dev/null
echo "OBJECT: $(basename "$obj")"

dmesg -n 1 2>/dev/null   # keep kernel printk off the serial console (it interleaves with our output block)

# Raw bpf events (observed, NOT signatures).
RAW="security_bpf security_bpf_prog bpf_attach"
# Signature/anti-rootkit coverage: every Tracee signature shipped in signatures/ (discovered from
# `tracee list`), plus the core rootkit-detection events. Nothing is dropped; stock-kernel noise
# is handled by the BASELINE below, not by exclusion.
SIGS="$(/root/t/tracee list --signatures-dir /root/t/signatures 2>/dev/null | awk -F'|' '$3 ~ /signatures/ {gsub(/ /,"",$2); print $2}') \
hooked_syscall hooked_seq_ops hooked_proc_fops hidden_kernel_module ftrace_hook"
SIGS=$(echo $SIGS | tr ' ' '\n' | sort -u | tr '\n' ' ')
[ "$(echo $SIGS | wc -w)" -ge 10 ] || fail "could not enumerate tracee signatures: $SIGS" 6
EXCLUDED_SIGS="none"
args=(--signatures-dir /root/t/signatures -o json -l debug)
for e in $RAW $SIGS; do args+=(-e "$e"); done
/root/t/tracee "${args[@]}" > /root/events.json 2> /root/tracee.err &
tpid=$!

savelogs() { cp /root/tracee.err /root/events.json /var/tmp/out/ 2>/dev/null; }
die() { savelogs; dmesg | tail -20 > /var/tmp/out/dmesg.txt; echo "ERROR: $1" | tee "$out"; kill "$tpid" 2>/dev/null; sync; exit "${2:-3}"; }
alive() { kill -0 "$tpid" 2>/dev/null; }
# Signature "findings" from events.json lines $1.. (1-based), raw bpf events excluded, one per line as
# <name>:<target> (sorted, unique). <target> is the hooked symbol, keyed on the REAL Tracee v0.23.2 schema:
#   ftrace_hook  : args[] entry {"name":"symbol","type":"const char*","value":"__x64_sys_ptrace"}
#   hooked_* (seq_ops/syscall/proc_fops): a single arg whose value is a map keyed by hooked
#                  symbol ("value":{"<sym>":{...}}); the keys are the targets.
# A signature whose event has neither (e.g. hooked_seq_ops with an empty "value":{}, or any signature
# without a symbol arg) FALLS BACK TO NAME-ONLY (<name>). Matching is on the exact pair, so a same-named
# signature on a NEW symbol is never masked by a baseline entry for a different symbol.
signames() { tail -n +"$1" /root/events.json | grep '"eventName":"' \
  | grep -vE '"eventName":"(security_bpf|security_bpf_prog|bpf_attach)"' | while IFS= read -r l; do
    n=${l#*\"eventName\":\"}; n=${n%%\"*}
    a=${l#*\"args\":}
    t=$(printf '%s\n' "$a" | grep -o '"name":"symbol","type":"[^"]*","value":"[^"]*"' | sed 's/.*"value":"\(.*\)"$/\1/')
    case "$n" in hooked_*) [ -n "$t" ] || t=$(printf '%s\n' "$a" | grep -o '"[^"]*":{' | sed 's/^"\(.*\)":{$/\1/' | grep -vx value) ;; esac
    if [ -z "$t" ]; then echo "$n"; else printf '%s\n' "$t" | sed "s/^/$n:/"; fi
  done | sort -u; }

# Ready marker: Tracee must be armed (probes attached, event loop started) before the object
# loads; with `-l debug` that is the "Starting handleEvents goroutine" log line. Do not race it.
ready=0
for _ in $(seq 1 90); do
  if grep -q "Starting handleEvents goroutine" /root/tracee.err 2>/dev/null; then ready=1; break; fi
  alive || break
  sleep 1
done
[ "$ready" = 1 ] || die "tracee never became ready (alive: $(alive && echo yes || echo no))"
sleep 8   # let startup/at-rest signature events (stock-kernel noise) land
alive || die "tracee died during startup"
echo "TRACEE_READY: yes"

# BASELINE: (signature:symbol) pairs that fire at rest, before anything of ours runs (e.g. ftrace_hook for the
# kernel's own hid_bpf trampoline on this stock kernel). Only pairs BEYOND this count as a trip
# (same signature on a new symbol is a trip).
B1=$(( $(wc -l < /root/events.json) + 1 ))
BASELINE=$(signames 1 | tr '\n' ' ')

# POSITIVE CONTROL: loading a harmless, not-yet-loaded kernel module must trip kernel_module_loading.
# If the detector cannot fire, the run is invalid.
ctl_mod=""
for m in dummy veth vfat loop; do
  lsmod | grep -q "^$m " && continue
  if modprobe "$m" 2>/root/modprobe.err; then ctl_mod=$m; break; fi
done
[ -n "$ctl_mod" ] || die "positive control: no harmless module could be loaded: $(cat /root/modprobe.err)" 7
sleep 5
alive || die "tracee died during positive control"
if tail -n +"$B1" /root/events.json | grep -q '"eventName":"kernel_module_loading"'; then CONTROL=pass
else CONTROL=fail; fi
rmmod "$ctl_mod" 2>/dev/null
[ "$CONTROL" = pass ] || die "POSITIVE_CONTROL: fail (loaded module $ctl_mod; kernel_module_loading did not fire) - detector not validated" 7
sleep 3

# Load the object; everything from L0 on is attributable to it.
L0=$(( $(wc -l < /root/events.json) + 1 ))
name=detprog
rm -f "/sys/fs/bpf/$name"
bpftool prog load "$obj" "/sys/fs/bpf/$name" 2>/root/load.err || die "LOAD FAILED: $(cat /root/load.err)" 4
echo "LOADED: $name"
sleep 6
alive || die "tracee exited before the capture finished (truncated log); verdict withheld" 8
kill "$tpid"; wait "$tpid" 2>/dev/null

# Prove Tracee observed THIS program: a bpf event from bpftool/detprog after the load.
if ! tail -n +"$L0" /root/events.json | grep -E '"eventName":"security_bpf(_prog)?"' | grep -qE '"processName":"bpftool"|detprog'; then
  die "tracee never observed the load of $name (no security_bpf/_prog event from bpftool/detprog)" 9
fi
nraw=$(tail -n +"$L0" /root/events.json | grep -c '"eventName":"security_bpf"')
# Signatures beyond baseline, from the load window only.
tripped=""
for s in $(signames "$L0"); do
  case " $BASELINE " in *" $s "*) ;; *) tripped="$tripped $s" ;; esac
done
savelogs
sync
{
  echo "OBJECT: $(basename "$obj")"
  echo "TRACEE_READY: yes (before load)"
  echo "POSITIVE_CONTROL: $CONTROL (module $ctl_mod -> kernel_module_loading)"
  echo "EXCLUDED_SIGS: $EXCLUDED_SIGS"
  echo "BASELINE_NOISE: ${BASELINE:-none}"
  echo "SECURITY_BPF_EVENTS: $nraw"
  if [ -n "$tripped" ]; then echo "SIGNATURE_TRIPPED: yes"; echo "SIGNATURES:$tripped"
  else echo "SIGNATURE_TRIPPED: no"; fi
  echo "---- event counts (whole run) ----"
  grep -o '"eventName":"[^"]*"' /root/events.json | sort | uniq -c
  echo "---- load-window events (raw JSON, first 40; full log in events.json) ----"
  tail -n +"$L0" /root/events.json | head -40
  echo "---- tracee ready/attach log ----"
  grep -E "Starting handleEvents|self loaded program" /root/tracee.err | cut -c1-200
} | tee "$out"
exit 0
