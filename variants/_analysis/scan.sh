#!/usr/bin/env bash
# scan.sh — in-container: compile each candidate technique object and report which
# WATCHED helper each one emits. Pure static analysis (no kernel, no privilege).
# Evidence for the "wall generalizes across behaviors" result.
set -uo pipefail

scan_one() {
  src="$1"
  name="$(basename "$src" .bpf.c)"
  if ! clang -O2 -g -target bpf -c "$src" -o "/tmp/$name.o" 2>/tmp/cc.log; then
    echo "  $name: COMPILE FAILED"
    sed 's/^/    /' /tmp/cc.log
    echo
    return
  fi
  helpers="$(ebpfkit-monitor report --asset "/tmp/$name.o" 2>/dev/null \
             | grep -E '^[[:space:]]+- Bpf' | grep -vE 'BpfProgType|BpfMapType' \
             | sed -E 's/^[[:space:]]+- //; s/:$//' | tr '\n' ' ')"
  w="missed"; o="missed"
  ebpfkit-monitor prog --asset "/tmp/$name.o" --helper BpfProbeWriteUser 2>/dev/null | grep -q . && w="CAUGHT"
  ebpfkit-monitor prog --asset "/tmp/$name.o" --helper BpfOverrideReturn 2>/dev/null | grep -q . && o="CAUGHT"
  echo "  $name"
  echo "    helpers emitted : $helpers"
  echo "    BpfProbeWriteUser: $w     BpfOverrideReturn: $o"
  echo
}

echo "############################################################"
echo "# Generalizing the wall: which WATCHED helper does each"
echo "# candidate technique emit? (static detector analysis)"
echo "#   Watched set: BpfProbeWriteUser (buffer edits),"
echo "#                BpfOverrideReturn (return-value tampering)"
echo "############################################################"
echo
echo "== behavior: hide a directory entry (getdents) =="
for f in /src/hide-dirent/*.bpf.c; do scan_one "$f"; done
echo "== behavior: hide content from read() =="
for f in /src/hide-from-read/*.bpf.c; do scan_one "$f"; done

echo "############################################################"
echo "# Read as: every technique emits a WATCHED helper. Buffer"
echo "# edits (overwrite OR LinkPro d_reclen-merge) need"
echo "# BpfProbeWriteUser; the only buffer-free option needs"
echo "# BpfOverrideReturn and is coarse (trailing-only). The"
echo "# verifier wall proving no helper-free buffer write exists"
echo "# is shared from ../falsify-file-read/strategy1-wall/."
echo "############################################################"
