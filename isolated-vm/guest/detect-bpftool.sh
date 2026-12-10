#!/bin/bash
# In-guest bpftool two-axis detector. Runs as root in the disposable guest.
# Input : /opt/payload/*.o  (the eBPF object injected by run-vm.sh)
# Output: /var/tmp/out/bpftool-verdict.txt
#   ENUMERABLE: yes|no                      (axis a: does `bpftool prog show` list the program)
#   HELPER <name>: visible|absent           (axis b: `bpftool prog dump xlated id N` contains helper)
obj=$(ls /opt/payload/*.o 2>/dev/null | head -1)
out=/var/tmp/out/bpftool-verdict.txt
mkdir -p /var/tmp/out
[ -n "$obj" ] || { echo "ERROR: no payload object in /opt/payload" | tee "$out"; exit 2; }
name=detprog
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
echo "OBJECT: $(basename "$obj")"

rm -rf "/sys/fs/bpf/$name"; mkdir -p "/sys/fs/bpf/$name"
# Whole-object inspection: loadall pins EVERY program of the object, so a flagged helper in a
# sibling program (not only the first) is seen. The object is caught if ANY of its programs
# presents a flagged helper in its xlated dump.
if ! bpftool prog loadall "$obj" "/sys/fs/bpf/$name" 2>/tmp/load.err; then
  echo "LOAD FAILED: $(cat /tmp/load.err)" | tee "$out"; exit 3
fi

# Collect every program id this object loaded (read from each pin).
ids=""
for pin in "/sys/fs/bpf/$name"/*; do
  [ -e "$pin" ] || continue
  i=$(bpftool -j prog show pinned "$pin" | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -1)
  [ -n "$i" ] && ids="$ids $i"
done
ids=$(echo $ids | tr ' ' '\n' | sort -un | tr '\n' ' ')
[ -n "$ids" ] || { echo "ERROR: could not capture any program id" | tee "$out"; exit 4; }

# Axis a: distinguish "command failed" from "ran, program not listed".
show=$(bpftool prog show 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then echo "SHOW FAILED (rc=$rc): $show" | tee "$out"; exit 5; fi

# Axis b: union the xlated disassembly of every program in the object; never trust "absent"
# unless each dump succeeded and holds real disassembly.
xl_all=""; enum_all=yes
for ID in $ids; do
  echo "$show" | grep -qE "^$ID:" || enum_all=no
  xl=$(bpftool prog dump xlated id "$ID" 2>&1); rc=$?
  if [ "$rc" -ne 0 ]; then echo "DUMP FAILED (rc=$rc) id=$ID: $xl" | tee "$out"; exit 6; fi
  if ! echo "$xl" | grep -qE '^ *[0-9]+: \([0-9a-f]{2}\)'; then
    echo "DUMP FAILED id=$ID: no disassembly in output: $xl" | tee "$out"; exit 6
  fi
  xl_all="$xl_all
$xl"
done
echo "$xl_all" | head -40
{
  echo "PROG_IDS:$ids"
  echo "PROGRAMS_INSPECTED: $(echo $ids | wc -w)"
  echo "ENUMERABLE: $enum_all"
  anyvis=0
  for h in bpf_probe_write_user bpf_override_return; do
    if echo "$xl_all" | grep -q "$h"; then echo "HELPER $h: visible"; anyvis=1
    else echo "HELPER $h: absent"; fi
  done
  [ "$enum_all" = no ] && [ "$anyvis" = 1 ] && echo "NOTE: helper visible but a program is unenumerable"
} | tee "$out"
exit 0
