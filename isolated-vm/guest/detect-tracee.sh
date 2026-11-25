#!/bin/bash
# In-guest Tracee behavioral detector. Runs as root in the disposable guest.
# Input : data ISO (label DETDATA) with tracee/ (binary + signatures/) and the eBPF *.o
# Output: /var/tmp/out/tracee-verdict.txt
#   SIGNATURE_TRIPPED: yes|no   (a Tracee signature/anti-rootkit event fired; a raw
#                                security_bpf event alone is NOT a signature -> no)
# followed by the captured event log.
out=/var/tmp/out/tracee-verdict.txt
mkdir -p /var/tmp/out /mnt/data /root/t
fail() { { echo "ERROR: $*"; } | tee "$out"; exit "${2:-2}"; }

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

# Raw bpf events (observed, NOT signatures) + signature/anti-rootkit events.
RAW="security_bpf security_bpf_prog bpf_attach"
SIGS="${TRACEE_SIGS:-syscall_hooking proc_fops_hooking kernel_module_loading hidden_file_created}"
args=(--signatures-dir /root/t/signatures -o json -l debug)
for e in $RAW $SIGS; do args+=(-e "$e"); done
/root/t/tracee "${args[@]}" > /root/events.json 2> /root/tracee.err &
tpid=$!

# Ready marker: Tracee must be armed (probes attached, event loop started) before the object
# loads; with `-l debug` that is the "Starting handleEvents goroutine" log line. Do not race it.
ready=0
for _ in $(seq 1 90); do
  if grep -q "Starting handleEvents goroutine" /root/tracee.err 2>/dev/null; then ready=1; break; fi
  kill -0 "$tpid" 2>/dev/null || break
  sleep 1
done
if [ "$ready" != 1 ]; then
  cp /root/tracee.err /root/events.json /var/tmp/out/ 2>/dev/null; dmesg | tail -20 > /var/tmp/out/dmesg.txt; free -m > /var/tmp/out/free.txt
  echo "ERROR: tracee never became ready (alive: $(kill -0 $tpid 2>&1 && echo yes))" | tee "$out"; exit 3
fi
sleep 3
echo "TRACEE_READY: yes"

name=detprog
rm -f "/sys/fs/bpf/$name"
bpftool prog load "$obj" "/sys/fs/bpf/$name" 2>/root/load.err || { echo "LOAD FAILED: $(cat /root/load.err)" | tee "$out"; kill "$tpid"; exit 4; }
echo "LOADED: $name"
sleep 6
kill "$tpid" 2>/dev/null; wait "$tpid" 2>/dev/null

# Verdict. Events carry "eventName"; raw bpf events are not signatures.
nraw=$(grep -c '"eventName":"security_bpf"' /root/events.json)
sigs=$(grep -o '"eventName":"[^"]*"' /root/events.json | sed 's/"eventName":"\(.*\)"/\1/' | sort | uniq -c \
       | grep -vwE 'security_bpf|security_bpf_prog|bpf_attach')
[ -s /root/events.json ] || fail "tracee captured no events: $(tail -20 /root/tracee.err)" 5
{
  echo "OBJECT: $(basename "$obj")"
  echo "TRACEE_READY: yes (before load)"
  echo "SECURITY_BPF_EVENTS: $nraw"
  if [ -n "$sigs" ]; then echo "SIGNATURE_TRIPPED: yes"; echo "SIGNATURES:"; echo "$sigs"
  else echo "SIGNATURE_TRIPPED: no"; fi
  echo "---- event counts ----"
  grep -o '"eventName":"[^"]*"' /root/events.json | sort | uniq -c
  echo "---- tracee events (raw JSON, first 40) ----"
  head -40 /root/events.json
  echo "---- tracee ready/attach log ----"
  grep -E "Starting handleEvents|self loaded program" /root/tracee.err | cut -c1-200
} | tee "$out"
exit 0
