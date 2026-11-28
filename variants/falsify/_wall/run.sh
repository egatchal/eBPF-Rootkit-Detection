#!/usr/bin/env bash
# run.sh — in-container driver for the Strategy 1 wall tests.
#   Test 1 (live kernel, needs --privileged): load probe_wall.bpf.o and show the
#           verifier rejects a kernel-memory write.
#   Test 2 (static):                            run the detector on seq_inject.bpf.o
#           and show the content helpers are present while BpfProbeWriteUser is not.
set -uo pipefail

echo "############################################################"
echo "# Strategy 1 wall tests"
echo "# Can a read() be falsified WITHOUT bpf_probe_write_user?"
echo "#   Test 1: can eBPF write kernel memory to redirect the read?"
echo "#   Test 2: are the seq content-injection helpers unflagged?"
echo "############################################################"
echo

# ---- Test 1: the kernel-write wall ----------------------------------------
echo "== TEST 1: verifier wall on kernel-memory write =="
echo "   Loading probe_wall.bpf.o — it tries to store through a kernel-side"
echo "   pointer to redirect what read() copies (Strategy 1, Lever B)."
mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
rm -f /sys/fs/bpf/probe_wall 2>/dev/null || true
if bpftool prog load /probe_wall.bpf.o /sys/fs/bpf/probe_wall 2>/tmp/verifier.log; then
    echo "   !! UNEXPECTED: the program LOADED — the kernel-write wall did NOT hold"
    echo "      on this kernel. That would be a real finding; investigate."
    sed 's/^/      /' /tmp/verifier.log
    rm -f /sys/fs/bpf/probe_wall 2>/dev/null || true
    T1="BREACHED"
else
    echo "   verifier REJECTED the load (expected). Verifier log:"
    sed 's/^/      /' /tmp/verifier.log
    T1="CONFIRMED"
fi
echo

# ---- Test 2: seq helpers are unflagged ------------------------------------
echo "== TEST 2: detector view of the seq content-injection object =="
echo "   ebpfkit-monitor report --asset seq_inject.bpf.o:"
ebpfkit-monitor report --asset /seq_inject.bpf.o >/tmp/report.log 2>&1
sed 's/^/      /' /tmp/report.log
echo
if grep -q "BpfProbeWriteUser" /tmp/report.log; then
    echo "   !! UNEXPECTED: BpfProbeWriteUser present — not a clean example object."
    T2="UNEXPECTED"
elif grep -qE "BpfSeqWrite|BpfSeqPrintf" /tmp/report.log; then
    echo "   Content helpers (BpfSeqWrite / BpfSeqPrintf) present; BpfProbeWriteUser ABSENT."
    echo "   A \`prog --helper BpfProbeWriteUser\` query would MISS this object."
    T2="CONFIRMED"
else
    echo "   !! seq helpers not detected — build or helper-ID mismatch; check seq_inject.bpf.c."
    T2="ERROR"
fi
echo

echo "############################################################"
echo "# VERDICT"
echo "#   Test 1 (kernel-write wall):     $T1"
echo "#   Test 2 (seq helpers unflagged): $T2"
echo "############################################################"
if [ "$T1" = "CONFIRMED" ] && [ "$T2" = "CONFIRMED" ]; then
cat <<'EOF'

Interpretation:
  * Test 1: eBPF cannot write kernel memory, so it cannot change the SOURCE of a
    read (fd / offset / page cache). Since the ONLY user-memory write helper is
    bpf_probe_write_user (the flagged one), Strategy 1 has no in-eBPF way to place
    attacker bytes in the buffer via a different write.
  * Test 2: a genuine unflagged content path EXISTS (seq_write / seq_printf), but
    it only feeds a reader already reading a BPF-backed fd. Redirecting a victim's
    read() to that fd is exactly the source-redirect Test 1 proves is walled off.

  => Strategy 1 as a pure-eBPF attack on an untouched victim is a DEAD END.
     That negative result is the finding — record it in ../result.md.
EOF
    exit 0
fi
echo "(one or more checks did not match expectation — see the per-test output above)"
exit 1
