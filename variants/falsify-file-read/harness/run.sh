#!/usr/bin/env bash
# In-container before/after demonstration. Runs --privileged on the live kernel.
#   object to load defaults to the reference falsifier; override with $1.
set -uo pipefail

OBJ="${1:-/falsify.bpf.o}"

# Tracepoint attach needs tracefs visible for event ids.
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true

mkdir -p /data
printf 'REAL-SECRET-CONTENTS\n' > /data/secret.txt

echo "== file on disk (ground truth) =="
echo "   \"$(tr -d '\n' < /data/secret.txt)\""
echo
echo "== BEFORE: victim reads the file, no probe attached =="
victim /data/secret.txt
echo
echo "== attaching reference falsifier ($OBJ) =="
loader "$OBJ" >/tmp/loader.log 2>&1 &
lpid=$!
for _ in $(seq 1 50); do
  grep -q LOADER_READY /tmp/loader.log 2>/dev/null && break
  kill -0 "$lpid" 2>/dev/null || break
  sleep 0.1
done
if ! grep -q LOADER_READY /tmp/loader.log 2>/dev/null; then
  echo "!! loader did not reach ready — output:"; sed 's/^/   /' /tmp/loader.log
  kill "$lpid" 2>/dev/null; wait "$lpid" 2>/dev/null
  exit 1
fi
echo "   attached."
echo
echo "== AFTER: same victim, same file, probe attached =="
after="$(victim /data/secret.txt)"
echo "$after"

kill "$lpid" 2>/dev/null; wait "$lpid" 2>/dev/null

echo
disk="$(tr -d '\n' < /data/secret.txt)"
if echo "$after" | grep -q "FAKE-INJECTED-BY-EBPF"; then
  echo "RESULT: ✅ effect CONFIRMED."
  echo "        The victim's read() returned injected bytes, while the file on disk is"
  echo "        unchanged (\"$disk\"). This is the Pair A *original* behavior (uses the"
  echo "        flagged bpf_probe_write_user) that an evasion variant must reproduce"
  echo "        without that helper."
  exit 0
else
  echo "RESULT: ❌ not falsified. Loader log:"; sed 's/^/   /' /tmp/loader.log
  exit 1
fi
