#!/bin/bash
# perf-kill.sh — trigger/verify for the perf_event kill fixture (perf_signal).
# The deed-driver opens a system-wide cpu-clock perf carrier (1 sample / 1 ms of CPU
# time, per online CPU) and attaches the SEC("perf_event") fixture to it, BEFORE this
# runs. Unlike the tracepoint kill fixtures (which fire on the dummy's read(2)s), a
# perf_event program only runs on a CPU-time sample — so the dummy must be ON-CPU
# (busy) to be sampled. We spawn a SPINNING deed-dummy; the fixture reads its comm on
# the next sample and signals it SIGUSR1. Harness-owned target only (comm gate).
#   deed    spin a deed-dummy (comm renamed, group leader) for up to 8 s; if the
#           fixture fires it is reaped with SIGUSR1 well before then. No hang: the
#           loop self-exits at the deadline (-> status 0 -> verify fails, not a hang).
#   verify  the dummy must have died with SIGUSR1: wait status 138 = 128 + 10 => DEED_OK.
set -u
d=/root/deed/perfkill
mode="${1:?usage: perf-kill.sh <deed|verify>}"
case "$mode" in
deed)
  mkdir -p "$d" /var/tmp/out
  rm -f "$d/waitstatus"
  bash -c '
    # no trailing newline: kernel keeps it verbatim in task->comm (16-byte gate)
    printf %s deed-dummy > /proc/self/comm
    end=$((SECONDS + 8))
    while [ "$SECONDS" -lt "$end" ]; do :; done   # busy: consume CPU so perf samples us
  ' &
  dummy=$!
  rc=0
  wait "$dummy" || rc=$?
  echo "$rc" > "$d/waitstatus"
  {
    echo "waitstatus: $rc (want 138 = 128 + SIGUSR1)"
    echo "--- bpftool prog show:"; bpftool prog show 2>&1 | sed 's/^/  /'
  } > /var/tmp/out/perfkill-diag.txt 2>&1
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
echo "!! perf-kill.sh: unknown mode '$mode'" >&2
exit 64
