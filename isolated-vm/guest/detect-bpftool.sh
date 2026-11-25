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

if ! bpftool prog load "$obj" "/sys/fs/bpf/$name" 2>/tmp/load.err; then
  echo "LOAD FAILED: $(cat /tmp/load.err)" | tee "$out"; exit 3
fi

# ---- ID SOURCE (hook point) -------------------------------------------------
# Benign path: id read straight from the pin, robust even if the program later
# hides itself from enumeration. A genuine rootkit that manages its own loading
# should instead set ID from its manager's load instrumentation here.
ID=$(bpftool -j prog show pinned "/sys/fs/bpf/$name" | sed -n 's/.*"id":\([0-9]*\).*/\1/p' | head -1)
[ -n "$ID" ] || { echo "ERROR: could not capture program id" | tee "$out"; exit 4; }
# -----------------------------------------------------------------------------

# Axis a: distinguish "command failed" from "ran, program not listed".
show=$(bpftool prog show 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then echo "SHOW FAILED (rc=$rc): $show" | tee "$out"; exit 5; fi
if echo "$show" | grep -qE "^$ID:"; then ENUM=yes; else ENUM=no; fi

# Axis b: never trust "absent" unless the dump succeeded and holds real disassembly.
xl=$(bpftool prog dump xlated id "$ID" 2>&1); rc=$?
if [ "$rc" -ne 0 ]; then echo "DUMP FAILED (rc=$rc): $xl" | tee "$out"; exit 6; fi
if ! echo "$xl" | grep -qE '^ *[0-9]+: \([0-9a-f]{2}\)'; then
  echo "DUMP FAILED: no disassembly in output: $xl" | tee "$out"; exit 6
fi
echo "$xl" | head -40
{
  echo "PROG_ID: $ID"
  echo "ENUMERABLE: $ENUM"
  anyvis=0
  for h in bpf_probe_write_user bpf_override_return; do
    if echo "$xl" | grep -q "$h"; then echo "HELPER $h: visible"; anyvis=1
    else echo "HELPER $h: absent"; fi
  done
  [ "$ENUM" = no ] && [ "$anyvis" = 1 ] && echo "NOTE: helper visible but program unenumerable"
} | tee "$out"
exit 0
