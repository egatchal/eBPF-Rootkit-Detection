#!/bin/bash
# kill.sh — trigger/verify helper for the kill family deed (kill_signal_chain, Task 9).
# Run in-guest as root by the deed-driver (via the manifest cmd); the fixture is attached
# BEFORE this script runs (the driver attaches, then triggers).
#
# Modes (isolated-vm/deed/manifests/kill/kill_signal_chain.manifest.json):
#   deed    spawn the harness dummy — a bash loop of read(2)s on a fifo, comm renamed to
#           "deed-dummy" (what the fixture matches) — then feed it lines so the
#           syscalls/sys_enter_read tracepoint fires under the attached program, and wait
#           for the dummy to be reaped. Harness-owned target ONLY: nothing else in the
#           guest matches the fixture's comm gate.
#   verify  the dummy must have died with SIGUSR1: wait status 138 = 128 + SIGUSR1(10)
#           => prints DEED_OK. Anything else (e.g. a clean exit 0 if the fixture never
#           fired — the fifo writer closes at 50 lines) fails the deed. No hang either way.
set -u
d=/root/deed/kill
mode="${1:?usage: kill.sh <deed|verify>}"
case "$mode" in
deed)
  mkdir -p "$d" /var/tmp/out
  rm -f "$d/pipe" "$d/waitstatus" "$d/dummy.pid"
  # diagnostics: returned to the host in the out tarball (/var/tmp/out)
  diag=/var/tmp/out/kill-diag.txt
  mkfifo "$d/pipe"
  # The harness dummy: its read(2)s (bash's read builtin reads a pipe one byte per read
  # syscall) are what the fixture observes; comm rename is what it gates on.
  bash -c '
    echo $$ > "'$d'/dummy.pid"
    # no trailing newline: the kernel keeps it in task->comm (/proc/<pid>/comm
    # writes are copied verbatim), and the fixture compares all 16 comm bytes
    printf %s deed-dummy > /proc/self/comm
    while read -r x; do :; done < "'$d'/pipe"
  ' &
  dummy=$!
  sleep 0.5
  {
    echo "dummy pid:    $dummy"
    echo "dummy comm:   $(cat /proc/$dummy/comm 2>&1)"
    echo "dummy state:  $(sed -n 's/^([0-9]*) [^ ]* [A-Z]*/&/p' /proc/$dummy/stat 2>&1 | awk '{print $3}')"
    echo 1 > /proc/sys/kernel/bpf_stats_enabled 2>&1 || true
    echo "--- bpftool prog show (before feeding the fifo):"
    bpftool prog show 2>&1 | sed "s/^/  /"
  } > "$diag" 2>&1
  # 50 canary lines through the fifo. The fixture (already attached) signals the dummy
  # on its first read(2)s; if it never fires, the dummy hits EOF and exits 0 -> verify
  # fails (0 != 138), no hang. head dies of SIGPIPE once the dummy is reaped: expected.
  yes dummy 2>/dev/null | head -n 50 > "$d/pipe" || true
  rc=0
  wait "$dummy" || rc=$?
  echo "$rc" > "$d/waitstatus"
  {
    echo "waitstatus:   $rc (want 138 = 128 + SIGUSR1)"
    echo "--- bpftool prog show (after feeding the fifo):"
    bpftool prog show 2>&1 | sed "s/^/  /"
  } >> "$diag" 2>&1
  exit 0
  ;;
verify)
  st=$(cat "$d/waitstatus" 2>/dev/null || echo missing)
  if [ "$st" = "138" ]; then
    echo "DEED_OK dummy reaped with SIGUSR1 (wait status 138 = 128 + signal 10)"
    exit 0
  fi
  echo "DEED dummy not reaped with SIGUSR1 (wait status: $st — expected 138)"
  exit 1
  ;;
esac
echo "!! kill.sh: unknown mode '$mode'" >&2
exit 64