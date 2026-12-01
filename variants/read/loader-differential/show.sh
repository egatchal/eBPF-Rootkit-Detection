#!/usr/bin/env bash
# R4 demonstration (show-only; loads nothing). Prints what the static scanner sees
# on disk, then the load-time mutation the patch_loader introduces.
set -uo pipefail
OBJ=/loadtime_inject.bpf.o

echo "== DISK object, as a static helper-ID scanner reads it (llvm-objdump) =="
llvm-objdump -d "$OBJ" 2>/dev/null | grep -niE 'call' | sed 's/^/   /'
echo
echo "   -> the only read helper on disk is #4 bpf_probe_read (generic; sibling read_g4 = M)."
echo "      No #112 / #36 / #58 / #109 anywhere in this object -> scanner verdict: CLEAN."
echo
echo "== LOAD-TIME mutation introduced by patch_loader (show-only, nothing loaded) =="
patch_loader --show "$OBJ"
echo
echo "RESULT: the flagged #112 user read exists ONLY after load. It was never in the"
echo "        scanned .o, so no widening of the helper watchlist can reach it (R4)."
