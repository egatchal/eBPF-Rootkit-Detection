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

# Optional data ISO (label DETDATA) for inputs too big for the base64 seed path.
# Carries /data (host DATA_DIR) and, when WITH_TRACEE=1, the build-time-staged /opt/tracee
# (as /tracee). The guest finds it with `blkid -t LABEL=DETDATA`.
DATA_ARGS=()
if [ -d /data ] || [ "${WITH_TRACEE:-}" = 1 ] || [ "${WITH_LOADTIME:-}" = 1 ]; then
  mkdir "$W/data"
  if [ -d /data ]; then cp -r /data/. "$W/data/"; fi
  if [ "${WITH_TRACEE:-}" = 1 ]; then [ -d /opt/tracee ] || { echo "!! /opt/tracee missing: stale image, rebuild with: docker build -t isolated-vm isolated-vm" >&2; exit 1; }; cp -r /opt/tracee "$W/data/tracee"; fi
  if [ "${WITH_LOADTIME:-}" = 1 ]; then [ -d /opt/loadtime ] || { echo "!! /opt/loadtime missing: stale image, rebuild with: docker build -t isolated-vm isolated-vm" >&2; exit 1; }; cp -r /opt/loadtime "$W/data/loadtime"; fi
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
