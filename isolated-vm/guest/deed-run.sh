#!/bin/bash
# deed-run.sh — generic in-guest deed runner (loadable corpus, Tasks 4-10).
# Staged by isolated-vm/deed/run-deed.sh onto the data ISO (label DETDATA) and run as
# ROOT inside the disposable guest (run-vm.sh + cloud-init; discarded).
#
# Data-ISO layout this script expects (all staged by run-deed.sh):
#   deed/            — the image's /opt/deed (WITH_DEED=1 staging: deed-driver binary)
#   deed-extra/      — the REPO overlay, so manifests/triggers land without an image
#                      rebuild whenever a family task adds them:
#     deed-extra/manifests/<family>/<fixture>.manifest.json + <fixture>.bpf.o
#                      (objects staged BESIDE their manifest — the driver chdirs to the
#                       manifest's own directory and resolves object paths there)
#     deed-extra/triggers/*.sh — family trigger scripts (referenced from manifest
#                      trigger/verify cmds by their in-guest absolute path
#                       /root/deed/triggers/<name>.sh)
#   deed-manifests   — the run list: one manifest path per line, relative to /root/deed
#   expected-cmdline — staged only when the runner had KERNEL_CMDLINE set (data-driven
#                      kernel-config-axis assert, same as guest/deed-smoke.sh)
#
# Output: /var/tmp/out/deed-<name>-verdict.txt per manifest (returned in the out
# tarball): MANIFEST, KERNEL, AXIS_CMDLINE, DRIVER_EXIT + driver stdout/stderr.
# Exit: 0 = every listed manifest verified (DEED_VERIFIED); the FIRST nonzero driver
# exit otherwise (4 = DEED_FAILED, 2 = DEED_DRIVER_ERROR); 3 = kernel-config axis
# assert failed; 2 = setup error. run-vm.sh propagates it as =====TASK-END rc=N=====.
out=/var/tmp/out
verdict="$out/deed-verdict.txt"
mkdir -p "$out" /mnt/data /root/deed
fail() { echo "ERROR: $*" | tee "$verdict"; exit 2; }

dev=$(blkid -t LABEL=DETDATA -o device | head -1)
[ -n "$dev" ] || fail "no DETDATA data disk"
mount -o ro "$dev" /mnt/data || fail "mount $dev failed"

# --- 1. kernel-config axis: assert the injected cmdline when the runner staged one ---
axis="not-requested (no KERNEL_CMDLINE on this run)"
if [ -f /mnt/data/expected-cmdline ]; then
  exp=$(cat /mnt/data/expected-cmdline)
  if grep -qF -- "$exp" /proc/cmdline; then
    axis="present (injected: $exp)"
  else
    {
      echo "AXIS_CMDLINE: MISSING"
      echo "KERNEL: $(uname -r)"
      echo "CMDLINE: $(cat /proc/cmdline)"
      echo "ERROR: kernel-config axis not applied: /proc/cmdline lacks '$exp'"
    } | tee "$verdict"
    exit 3
  fi
fi

# --- 2. deed tree: image /opt/deed (driver) + repo overlay (manifests + triggers) ---
[ -x /mnt/data/deed/deed-driver ] \
  || fail "deed-driver missing from data disk (stale image? rebuild: docker build -t isolated-vm isolated-vm)"
cp -r /mnt/data/deed/. /root/deed/ || fail "copy deed tree failed"
chmod +x /root/deed/deed-driver
if [ -d /mnt/data/deed-extra/manifests ]; then
  cp -r /mnt/data/deed-extra/manifests/. /root/deed/manifests/ || fail "overlay manifests failed"
fi
if [ -d /mnt/data/deed-extra/triggers ]; then
  mkdir -p /root/deed/triggers
  cp -r /mnt/data/deed-extra/triggers/. /root/deed/triggers/ || fail "overlay triggers failed"
  chmod +x /root/deed/triggers/*.sh 2>/dev/null || true
fi
[ -f /mnt/data/deed-manifests ] || fail "deed-manifests list missing from data disk"
[ -f /sys/kernel/btf/vmlinux ] || fail "no kernel BTF"
# bpffs: nothing in a stock manifest pins, but family manifests may (deed-smoke.sh
# comment) — mount exactly like every other deed/detector guest script here.
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf

# --- 3. run each manifest SEQUENTIALLY (one driver process at a time: attach ends
#        with its process, so hooks never co-exist across manifests) ---
rc=0
n=0
while IFS= read -r m; do
  [ -n "$m" ] || continue
  n=$((n + 1))
  name=$(basename "$m" .manifest.json)
  /root/deed/deed-driver "/root/deed/$m" > /root/driver.out 2> /root/driver.err
  drc=$?
  {
    echo "MANIFEST: $m"
    echo "KERNEL: $(uname -r)"
    echo "AXIS_CMDLINE: $axis"
    echo "DRIVER_EXIT: $drc"
    echo "---- driver stdout ----"
    cat /root/driver.out
    echo "---- driver stderr ----"
    cat /root/driver.err
  } | tee "$out/deed-$name-verdict.txt"
  if [ "$drc" -ne 0 ] && [ "$rc" -eq 0 ]; then rc="$drc"; fi
done < /mnt/data/deed-manifests
[ "$n" -gt 0 ] || fail "deed-manifests listed no manifests"
echo "DEED_RUNS: $n, FIRST_NONZERO_EXIT: $rc" | tee -a "$verdict"
exit "$rc"