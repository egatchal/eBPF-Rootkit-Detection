#!/bin/bash
# In-guest load-time helper-ID monitor. Runs as root in the disposable guest.
# Input : data ISO (label DETDATA) with loadtime/ (loadtime-monitor + loadtime.bpf.o) and the eBPF *.o under test
# Output: /var/tmp/out/loadtime-verdict.txt
#   MONITOR_ARMED: yes   (kprobes on bpf_check + check_helper_call attached BEFORE the load)
#   LOAD_OBSERVED: yes   (the monitor saw the verifier run for THIS program, attributed by loader pid, name for display)
#   HELPER_IDS: <ids>    (the kernel's own helper-id set for that load, from insn->imm in check_helper_call)
#   HELPER <name> (id N): seen            per captured helper
#   HELPER bpf_probe_write_user: seen|absent / bpf_override_return: seen|absent   (flagged helpers; only
#       emitted once LOAD_OBSERVED, so "absent" is trustworthy)
# Any ERROR verdict has no LOAD_OBSERVED line.
out=/var/tmp/out/loadtime-verdict.txt
mkdir -p /var/tmp/out /mnt/data /root/lt
fail() { echo "ERROR: $*" | tee "$out"; exit "${2:-2}"; }

dev=$(blkid -t LABEL=DETDATA -o device | head -1)
[ -n "$dev" ] || fail "no DETDATA data disk"
mount -o ro "$dev" /mnt/data || fail "mount $dev failed"
cp /mnt/data/loadtime/* /root/lt/ && chmod +x /root/lt/loadtime-monitor || fail "copy monitor failed"
obj=$(ls /mnt/data/*.o 2>/dev/null | head -1)
[ -n "$obj" ] || fail "no .o on data disk"
cp "$obj" /root/obj.o; obj=/root/obj.o
[ -f /sys/kernel/btf/vmlinux ] || fail "no kernel BTF"
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
dmesg -n 1 2>/dev/null
echo "OBJECT: $(basename "$obj")"

/root/lt/loadtime-monitor /root/lt/loadtime.bpf.o > /root/events.txt 2> /root/monitor.err &
mpid=$!
alive() { kill -0 "$mpid" 2>/dev/null; }
die() { cp /root/events.txt /root/monitor.err /var/tmp/out/ 2>/dev/null; echo "ERROR: $1" | tee "$out"; kill "$mpid" 2>/dev/null; sync; exit "${2:-3}"; }

armed=0
for _ in $(seq 1 30); do
  grep -q '^ARMED' /root/events.txt 2>/dev/null && { armed=1; break; }
  alive || break
  sleep 1
done
[ "$armed" = 1 ] || die "monitor never armed (probe attach failed?): $(cat /root/monitor.err)" 3
echo "MONITOR: $(grep '^ARMED' /root/events.txt)"

name=detprog
rm -f "/sys/fs/bpf/$name"
# Run the load as a background child so we know the loading task's own pid: the kernel-side BEGIN/HELPER
# events carry the loader's tgid, which is the key for attribution (names are display-only).
bpftool prog load "$obj" "/sys/fs/bpf/$name" 2>/root/load.err &
lpid=$!
wait "$lpid" || die "LOAD FAILED: $(cat /root/load.err)" 4
echo "LOADED: $name"
# Program name as the kernel recorded it == attr->prog_name seen by the monitor.
pname=$(bpftool -j prog show pinned "/sys/fs/bpf/$name" | sed -n 's/.*"name":"\([^"]*\)".*/\1/p' | head -1)
[ -n "$pname" ] || die "could not read loaded program name" 5
sleep 3
alive || die "monitor died during capture; verdict withheld: $(cat /root/monitor.err)" 8
kill "$mpid"; wait "$mpid" 2>/dev/null
cp /root/events.txt /var/tmp/out/ 2>/dev/null

# Dropped events (ringbuf full / tid-map full) would look like "helper absent": fail instead.
grep -qx 'DROPS 0' /root/events.txt || die "monitor dropped events or never reported its drop counter ($(grep ^DROPS /root/events.txt)); verdict withheld" 11

# Whole-object inspection: a multi-program object can place the flagged helper in a SIBLING program
# (e.g. falsify keeps bpf_probe_write_user in its sys_exit_read program, not the pinned
# sys_enter_read one). bpftool prog load brings EVERY program of the object into the kernel, so the
# monitor already recorded a BPF_PROG_LOAD for each. Union the helper ids across every program this
# loader pid loaded ($lpid = the kernel's tgid for the task that issued BPF_PROG_LOAD), rather than
# attributing the verdict to the single pinned program.
seqs=$(grep "^BEGIN seq=[0-9]* pid=$lpid " /root/events.txt | sed 's/^BEGIN seq=\([0-9]*\) .*/\1/' | sort -un)
[ -n "$seqs" ] || die "monitor never observed any BPF_PROG_LOAD from loader pid $lpid (saw $(grep -c '^BEGIN' /root/events.txt) BEGIN, $(grep -c '^HELPER' /root/events.txt) HELPER)" 9
ids=$(for s in $seqs; do grep "^HELPER seq=$s " /root/events.txt; done | sed 's/.* id=\([0-9]*\) name=\(.*\)$/\1 \2/' | sort -un)
[ -n "$ids" ] || die "loads from pid $lpid observed (seqs $(echo $seqs | tr '\n' ' ')) but no helper-call insns captured; probe args likely wrong for this kernel" 10
{
  echo "OBJECT: $(basename "$obj")"
  echo "KERNEL: $(uname -r)"
  echo "MONITOR_ARMED: yes (before load)"
  echo "PROBES: $(grep '^ARMED' /root/events.txt | sed 's/ARMED probe=//') (kprobe), bpf_check (kprobe)"
  echo "PROG_NAME: $pname"
  echo "DROPPED_EVENTS: 0"
  echo "COVERAGE: helper calls only; kfunc calls (check_kfunc_call) NOT observed - an \"absent\" verdict is not proof of a benign program"
  echo "COVERAGE: only loads AFTER the monitor armed are seen; programs already loaded are invisible"
  echo "LOAD_OBSERVED: yes"
  echo "HELPER_IDS: $(echo "$ids" | awk '{printf "%s ", $1}' | sed 's/ $//')"
  echo "$ids" | while read -r i n; do echo "HELPER $n (id $i): seen"; done
  for h in bpf_probe_write_user bpf_override_return; do
    if echo "$ids" | awk '{print $2}' | grep -qx "$h"; then :; else echo "HELPER $h: absent"; fi
  done
  for h in bpf_probe_write_user bpf_override_return; do
    echo "$ids" | awk '{print $2}' | grep -qx "$h" && echo "HELPER $h: seen"
  done
  echo "---- raw events for this load (seq $seq) ----"
  grep -E "^(BEGIN|HELPER) seq=$seq " /root/events.txt
} | tee "$out"
exit 0
