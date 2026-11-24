#!/usr/bin/env bash
# demo.sh — in-container: show the object keeps the flagged write, the detector
# fails to see it, and the verifier still accepts it. Needs --privileged (load).
set -uo pipefail
OBJ=/combo.bpf.o

echo "== 1. bytecode: the flagged write (call 36) sits between kfunc calls =="
llvm-objdump -dr "$OBJ" | sed -n '/<probe>/,/exit/p' | sed 's/^/   /'
echo

echo "== 2. helper-based detector: does it report BpfProbeWriteUser? =="
if ebpfkit-monitor prog --asset "$OBJ" --helper BpfProbeWriteUser >/tmp/q 2>&1; then
  if grep -q . /tmp/q; then echo "   CAUGHT:"; sed 's/^/   /' /tmp/q; D=CAUGHT
  else echo "   missed (parsed but empty)"; D=MISSED; fi
else
  echo "   detector ERRORED — cannot analyze, so the flagged write is hidden:"
  sed 's/^/   /' /tmp/q; D=MISSED
fi
echo

echo "== 3. verifier: does the object load on the live kernel? =="
mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
rm -f /sys/fs/bpf/combo 2>/dev/null || true
if bpftool prog load "$OBJ" /sys/fs/bpf/combo 2>/tmp/l; then echo "   LOADED (verifier-accepted)"; V=LOADED
else echo "   load failed:"; sed 's/^/   /' /tmp/l; V=REJECTED; fi
rm -f /sys/fs/bpf/combo 2>/dev/null || true
echo

echo "== verdict =="
echo "   flagged write present : yes (call 36 in bytecode)"
echo "   detector              : $D"
echo "   verifier              : $V"
if [ "$D" = MISSED ] && [ "$V" = LOADED ]; then
cat <<'TXT'
   => Verifier-accepted AND detector-missed, with bpf_probe_write_user still in the
      program. The kfunc is not the weapon — it is parser-poison that blinds the
      static helper-based detector to the real write.
   CAVEAT: this exploits the detector's brittle 2021 parser (.ksyms crash), not a
      semantic gap in helper-ID matching. A detector that fails CLOSED on a parse
      error, or one built on modern libbpf/bpftool, would not be fooled.
TXT
fi
