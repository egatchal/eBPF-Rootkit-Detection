#!/bin/bash
# Runs INSIDE the isolated-vm container (invoked by run-vm.sh). Not for direct host use.
# Env: SCRIPT = path (in container) of the in-guest script.
# Mounts: /cache (base image cache), /out (host output dir).
set -e
if [ ! -f /cache/base.img ]; then
  echo ">> fetching Ubuntu 24.04 cloud image (cached after first run)..." >&2
  curl -fsSL -o /cache/base.img.part https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img
  mv /cache/base.img.part /cache/base.img
fi

# Overlay + seed live in $W and are always discarded.
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
qemu-img create -f qcow2 -F qcow2 -b /cache/base.img "$W/disk.qcow2" >/dev/null
mkdir "$W/seed"
printf 'instance-id: vm-%s\nlocal-hostname: guest\n' "$(date +%s)" > "$W/seed/meta-data"

B64=$(base64 -w0 "$SCRIPT")
PAYLOAD_ENTRY=""
if [ -n "${PAYLOAD:-}" ]; then
  PAYLOAD_ENTRY="  - path: /opt/payload/$(basename "$PAYLOAD")
    permissions: \"0644\"
    encoding: b64
    content: $(base64 -w0 "$PAYLOAD")"
fi
cat > "$W/seed/user-data" <<U
#cloud-config
# serial-getty on ttyS0 vhangup()s the tty when it starts, silently dropping the runner's later
# output (the lost-TASK-END flakiness). Mask it before it can start; the console is output-only here.
bootcmd:
  - [ systemctl, mask, --now, "serial-getty@ttyS0.service" ]
write_files:
$PAYLOAD_ENTRY
  - path: /usr/local/bin/task.sh
    permissions: "0755"
    encoding: b64
    content: $B64
  - path: /usr/local/bin/runner.sh
    permissions: "0755"
    content: |
      #!/bin/sh
      mkdir -p /var/tmp/out
      {
      echo "=====TASK-BEGIN====="
      /usr/local/bin/task.sh
      rc=\$?
      echo "=====TASK-END rc=\$rc====="
      echo "=====OUT-BEGIN====="
      tar -C /var/tmp/out -czf - . 2>/dev/null | base64 -w0; echo
      echo "=====OUT-END====="
      } > /dev/ttyS0 2>&1
      poweroff
runcmd:
  - [ /usr/local/bin/runner.sh ]
U
genisoimage -quiet -output "$W/seed.iso" -volid cidata -joliet -rock "$W/seed/user-data" "$W/seed/meta-data"

# Kernel-config axis (KERNEL_CMDLINE): extra kernel command line for the boot,
# e.g. KERNEL_CMDLINE="lsm=apparmor,integrity,bpf" enables the BPF-LSM while
# keeping Ubuntu's default security stack. QEMU's -append only takes effect
# with -kernel (direct kernel boot); a disk boot takes its command line from
# GRUB's grub.cfg — so the axis is applied by booting the overlay ONCE first
# with a provisioning seed (write the extra cmdline into /etc/default/grub.d/,
# update-grub, poweroff), then booting the real seed below on the same overlay.
# Distinct instance-id from the real seed: a repeated instance-id makes
# cloud-init skip per-instance runcmd on the second boot.
# Unset (default) = no provisioning boot, single boot, today's behavior bit-identical.
if [ -n "${KERNEL_CMDLINE:-}" ]; then
  mkdir "$W/axis"
  printf 'instance-id: axis-%s\nlocal-hostname: guest\n' "$(date +%s)" > "$W/axis/meta-data"
  cat > "$W/axis/user-data" <<A
#cloud-config
bootcmd:
  - [ systemctl, mask, --now, "serial-getty@ttyS0.service" ]
write_files:
  - path: /usr/local/bin/axis-provision.sh
    permissions: "0755"
    content: |
      #!/bin/sh
      set -e
      mkdir -p /etc/default/grub.d
      printf 'GRUB_CMDLINE_LINUX="%s"\n' '$KERNEL_CMDLINE' > /etc/default/grub.d/90-kernel-axis.cfg
      update-grub
      poweroff
runcmd:
  - [ /usr/local/bin/axis-provision.sh ]
A
  genisoimage -quiet -output "$W/axis.iso" -volid cidata -joliet -rock "$W/axis/user-data" "$W/axis/meta-data"
  echo ">> kernel-config axis: provisioning boot (extra cmdline: $KERNEL_CMDLINE)" >&2
  timeout 240 qemu-system-x86_64 -enable-kvm -cpu host -m 3072 -smp 2 -nographic -nic user,restrict=on \
    -drive file="$W/disk.qcow2",if=virtio -drive file="$W/axis.iso",if=virtio,format=raw,media=cdrom \
    < /dev/null > "$W/axis-console.log" 2>&1 || echo "!! kernel-config axis provisioning boot exited non-zero/timeout (the real boot continues; the /proc/cmdline assert in the guest script is the gate)" >&2
fi

# Optional data ISO (label DETDATA) for inputs too big for the base64 seed path.
# Carries /data (host DATA_DIR) and, when WITH_TRACEE=1, the build-time-staged /opt/tracee
# (as /tracee). The guest finds it with `blkid -t LABEL=DETDATA`.
DATA_ARGS=()
if [ -d /data ] || [ "${WITH_TRACEE:-}" = 1 ] || [ "${WITH_LOADTIME:-}" = 1 ] || [ "${WITH_DEED:-}" = 1 ]; then
  mkdir "$W/data"
  if [ -d /data ]; then cp -r /data/. "$W/data/"; fi
  if [ "${WITH_TRACEE:-}" = 1 ]; then [ -d /opt/tracee ] || { echo "!! /opt/tracee missing: stale image, rebuild with: docker build -t isolated-vm isolated-vm" >&2; exit 1; }; cp -r /opt/tracee "$W/data/tracee"; fi
  if [ "${WITH_LOADTIME:-}" = 1 ]; then [ -d /opt/loadtime ] || { echo "!! /opt/loadtime missing: stale image, rebuild with: docker build -t isolated-vm isolated-vm" >&2; exit 1; }; cp -r /opt/loadtime "$W/data/loadtime"; fi
  if [ "${WITH_DEED:-}" = 1 ]; then [ -d /opt/deed ] || { echo "!! /opt/deed missing: stale image, rebuild with: docker build -t isolated-vm isolated-vm" >&2; exit 1; }; cp -r /opt/deed "$W/data/deed"; fi
  genisoimage -quiet -output "$W/data.iso" -volid DETDATA -iso-level 3 -joliet -rock "$W/data"
  DATA_ARGS=(-drive file="$W/data.iso",if=virtio,format=raw,media=cdrom)
fi

# restrict=on: guest gets NAT'd DHCP/DNS only; no route to the host or the internet.
timeout 600 qemu-system-x86_64 -enable-kvm -cpu host -m 3072 -smp 2 -nographic -nic user,restrict=on \
  -drive file="$W/disk.qcow2",if=virtio -drive file="$W/seed.iso",if=virtio,format=raw,media=cdrom \
  ${DATA_ARGS[@]+"${DATA_ARGS[@]}"} \
  < /dev/null > /out/console.log 2>&1 || echo "!! qemu exited non-zero/timeout" >&2

tr -d '\r' < /out/console.log > "$W/console.clean"
sed -n '/=====TASK-BEGIN=====/,/=====TASK-END/p' "$W/console.clean" > /out/guest.log
rm -rf /out/out; mkdir -p /out/out
sed -n '/=====OUT-BEGIN=====/,/=====OUT-END=====/p' "$W/console.clean" | sed '1d;$d' | tr -d '\n' \
  | base64 -d 2>/dev/null | tar -xz -C /out/out 2>/dev/null || true
# Hand output back to the invoking host user (avoid root-owned files in the bind mount).
[ -n "${OWNER:-}" ] && chown -R "$OWNER" /out 2>/dev/null || true
