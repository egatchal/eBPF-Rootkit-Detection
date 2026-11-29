#!/bin/bash
# deed-driver-guest.sh — in-guest happy-path self-test for the deed-driver (Task 2).
# Runs as ROOT in the disposable guest (run-vm.sh + cloud-init; the guest is discarded).
# Input : data ISO (label DETDATA) carrying deed/ = {deed-driver, tests/deed_test.bpf.o,
#         tests/deed_test.manifest.json} — staged out of the isolated-vm image's /opt/deed
#         by tests/test_driver_manifest.py into the DATA_DIR.
# Output: /var/tmp/out/deed-verdict.txt — DRIVER_EXIT line + the driver's stdout/stderr
#         (returned to the host via the run-vm.sh out tarball).
# Exit  : the deed-driver's OWN exit code (0 = DEED_VERIFIED: yes), so run-vm.sh's
#         =====TASK-END rc=N===== propagates the verdict to the host test.
out=/var/tmp/out/deed-verdict.txt
mkdir -p /var/tmp/out /mnt/data /root/deed
fail() { echo "ERROR: $*" | tee "$out"; exit 2; }

dev=$(blkid -t LABEL=DETDATA -o device | head -1)
[ -n "$dev" ] || fail "no DETDATA data disk"
mount -o ro "$dev" /mnt/data || fail "mount $dev failed"
cp -r /mnt/data/deed/. /root/deed/ && chmod +x /root/deed/deed-driver \
  || fail "copy deed-driver from data disk failed"
[ -f /root/deed/tests/deed_test.bpf.o ] || fail "deed_test.bpf.o missing from data disk"
[ -f /root/deed/tests/deed_test.manifest.json ] || fail "deed_test.manifest.json missing from data disk"
[ -f /sys/kernel/btf/vmlinux ] || fail "no kernel BTF"
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

/root/deed/deed-driver /root/deed/tests/deed_test.manifest.json \
  > /root/driver.out 2> /root/driver.err
rc=$?
cp /root/driver.out /root/driver.err /var/tmp/out/ 2>/dev/null
{
  echo "KERNEL: $(uname -r)"
  echo "DRIVER_EXIT: $rc"
  echo "---- driver stdout ----"
  cat /root/driver.out
  echo "---- driver stderr ----"
  cat /root/driver.err
} | tee "$out"
exit "$rc"