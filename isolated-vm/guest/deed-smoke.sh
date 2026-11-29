#!/bin/bash
# In-guest deed smoke (Task 3, loadable corpus): proves BOTH new harness axes
# in one disposable boot.
#   1. kernel-config axis: the KERNEL_CMDLINE the runner injected (run-vm.sh ->
#      vm-inner.sh -> grub provisioning boot) must actually be applied — assert
#      it is present in /proc/cmdline, and fail loudly if it is not.
#   2. deed-driver plumbing: WITH_DEED=1 stages the image's /opt/deed onto the
#      data ISO (label DETDATA); the driver loads + attaches the smoke fixture
#      (tracepoint syscalls/sys_enter_openat), runs the manifest trigger, and
#      the verify command must see the deed (plant file + non-empty smoke_map).
# Runs as ROOT inside the disposable guest (run-vm.sh + cloud-init; discarded).
# Input : data ISO (label DETDATA) with
#           deed/           — the image's /opt/deed (deed-driver + tests + manifests)
#           smoke_load.bpf.o — the smoke fixture (variants/_demos/), staged by the runner
#           expected-cmdline  — the injected KERNEL_CMDLINE, staged by the runner
#                              (data-driven assert: the expected value is not hardcoded here)
# Output: /var/tmp/out/smoke-verdict.txt (returned to the host in the out tarball)
# Exit  : the deed-driver's OWN exit code (0 = DEED_VERIFIED: yes) so run-vm.sh's
#          =====TASK-END rc=N===== propagates the verdict to the host;
#          3 = kernel-config axis assert failed; 2 = setup error.
out=/var/tmp/out/smoke-verdict.txt
mkdir -p /var/tmp/out /mnt/data /root/deed
fail() { echo "ERROR: $*" | tee "$out"; exit 2; }

dev=$(blkid -t LABEL=DETDATA -o device | head -1)
[ -n "$dev" ] || fail "no DETDATA data disk"
mount -o ro "$dev" /mnt/data || fail "mount $dev failed"

# --- 1. kernel-config axis: the injected cmdline must be in /proc/cmdline ---
cmdline=$(cat /proc/cmdline)
[ -f /mnt/data/expected-cmdline ] || fail "expected-cmdline missing from data disk (runner must stage KERNEL_CMDLINE into DATA_DIR)"
exp=$(cat /mnt/data/expected-cmdline)
if grep -qF -- "$exp" /proc/cmdline; then
  echo "AXIS_CMDLINE: present (injected: $exp)"
else
  {
    echo "AXIS_CMDLINE: MISSING"
    echo "KERNEL: $(uname -r)"
    echo "CMDLINE: $cmdline"
    echo "ERROR: kernel-config axis not applied: /proc/cmdline lacks '$exp'"
  } | tee "$out"
  exit 3
fi

# --- 2. deed-driver plumbing: driver + manifest + fixture object ---
cp -r /mnt/data/deed/. /root/deed/ && chmod +x /root/deed/deed-driver \
  || fail "copy deed-driver from data disk failed"
[ -f /root/deed/manifests/smoke.manifest.json ] || fail "smoke.manifest.json missing from data disk (stale image? rebuild: docker build -t isolated-vm isolated-vm)"
[ -f /mnt/data/smoke_load.bpf.o ] || fail "smoke_load.bpf.o missing from data disk (runner must build + stage it)"
cp /mnt/data/smoke_load.bpf.o /root/deed/manifests/ || fail "staging smoke_load.bpf.o beside the manifest failed"
[ -f /sys/kernel/btf/vmlinux ] || fail "no kernel BTF"
# bpffs is not strictly needed by THIS manifest (the driver keeps its links as fds,
# nothing is pinned; bpftool finds maps by name without pinning) — mounted anyway,
# exactly like every other deed/detector guest script in this harness
# (tests/deed-driver-guest.sh, detect-loadtime.sh): later family manifests may pin
# programs/maps at /sys/fs/bpf, and a missing bpffs would then fail mid-run.
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

/root/deed/deed-driver /root/deed/manifests/smoke.manifest.json \
  > /root/driver.out 2> /root/driver.err
rc=$?
cp /root/driver.out /root/driver.err /var/tmp/out/ 2>/dev/null
{
  echo "KERNEL: $(uname -r)"
  echo "CMDLINE: $cmdline"
  echo "AXIS_CMDLINE: present (injected: $exp)"
  echo "DRIVER_EXIT: $rc"
  echo "---- driver stdout ----"
  cat /root/driver.out
  echo "---- driver stderr ----"
  cat /root/driver.err
} | tee "$out"
exit "$rc"