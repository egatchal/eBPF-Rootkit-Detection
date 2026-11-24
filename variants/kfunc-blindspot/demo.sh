#!/usr/bin/env bash
# demo.sh — in-container: show the object calls kfuncs, then run the helper-based
# detector on it and record what happens. Pure static analysis (no kernel).
set -uo pipefail

OBJ=/kfunc_probe.bpf.o

echo "=== 1. the object's calls (helper ID vs kfunc) ==="
llvm-objdump -dr "$OBJ" | sed -n '/<probe>/,/exit/p' | sed 's/^/   /'
echo
echo "   call 14            = bpf_get_current_pid_tgid  (normal helper — control)"
echo "   call -1 + R_BPF... = bpf_rcu_read_lock/unlock  (kfuncs, BTF-relocated symbols)"
echo

echo "=== 2. helper-based detector on the same object ==="
if ebpfkit-monitor report --asset "$OBJ" >/tmp/out 2>&1; then
  echo "   report SUCCEEDED:"
  sed 's/^/      /' /tmp/out
  if grep -q "BpfGetCurrentPidTgid" /tmp/out; then V="PARSED"; else V="PARTIAL"; fi
else
  echo "   detector FAILED TO PARSE THE OBJECT:"
  sed 's/^/      /' /tmp/out
  V="BLIND"
fi
echo

echo "=== verdict ==="
case "$V" in
  BLIND)
    cat <<'TXT'
   One kfunc makes the object UNANALYZABLE: ebpfkit-monitor aborts on the .ksyms
   section and produces NO helper report — not even the normal
   bpf_get_current_pid_tgid call. A kfunc-using program is a blind spot for this
   static helper-based detector (it fails on parse: crash, no output).
TXT
    ;;
  PARTIAL)
    echo "   Detector parsed but did not report the control helper — investigate."
    ;;
  PARSED)
    echo "   Detector parsed and reported helpers; check whether kfuncs appear."
    ;;
esac
