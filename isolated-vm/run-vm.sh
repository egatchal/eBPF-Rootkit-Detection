#!/usr/bin/env bash
# run-vm.sh <in-guest-script> <host-output-dir> [payload-file]
# Optional payload-file is copied into the guest at /opt/payload/<basename> (read-only input).
# Boots a throwaway Ubuntu 24.04 guest under QEMU/KVM inside a container, with no
# route out (-nic user,restrict=on), runs <in-guest-script> as root via a cloud-init
# NoCloud seed ISO, captures its serial output to <host-output-dir>/guest.log, and
# powers the guest off. Files the script leaves in /var/tmp/out inside the guest are
# returned in <host-output-dir>/out/. Exit code = the script's exit code.
# The qcow2 overlay lives in the container and is always discarded (trap in vm-inner.sh).
set -euo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ $# -eq 2 ] || [ $# -eq 3 ] || { echo "usage: $0 <in-guest-script> <host-output-dir> [payload-file]" >&2; exit 64; }

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}

script="$1"; [ -f "$script" ] || { echo "!! no such script: $script" >&2; exit 64; }
mkdir -p "$2" "$here/.cache"
outdir="$(hostpath "$2")"
cache="$(hostpath "$here/.cache")"
sdir="$(hostpath "$(dirname "$script")")"
sname="$(basename "$script")"
inner="$(hostpath "$here")/vm-inner.sh"
payload_args=()
if [ $# -eq 3 ]; then
  [ -f "$3" ] || { echo "!! no such payload: $3" >&2; exit 64; }
  pdir="$(hostpath "$(dirname "$3")")"; pname="$(basename "$3")"
  payload_args=(-v "$pdir/$pname:/payload/$pname:ro" -e PAYLOAD="/payload/$pname")
fi

# Optional large inputs: DATA_DIR=<host dir> and/or WITH_TRACEE=1 -> data ISO (label DETDATA).
if [ -n "${DATA_DIR:-}" ]; then payload_args+=(-v "$(hostpath "$DATA_DIR"):/data:ro"); fi
if [ "${WITH_TRACEE:-}" = 1 ]; then payload_args+=(-e WITH_TRACEE=1); fi
if [ "${WITH_LOADTIME:-}" = 1 ]; then payload_args+=(-e WITH_LOADTIME=1); fi
if [ "${WITH_DEED:-}" = 1 ]; then payload_args+=(-e WITH_DEED=1); fi
# Kernel-config axis: extra kernel cmdline for the guest (e.g. lsm=apparmor,integrity,bpf).
if [ -n "${KERNEL_CMDLINE:-}" ]; then payload_args+=(-e KERNEL_CMDLINE="$KERNEL_CMDLINE"); fi

if ! docker image inspect isolated-vm >/dev/null 2>&1; then
  echo ">> building isolated-vm image..." >&2
  docker build -t isolated-vm "$(hostpath "$here")"
fi

echo ">> booting disposable guest (KVM, restrict=on)..." >&2
docker run --rm --device /dev/kvm \
  -v "$cache:/cache" -v "$sdir:/task:ro" -v "$outdir:/out" -v "$inner:/vm-inner.sh:ro" \
  ${payload_args[@]+"${payload_args[@]}"} -e OWNER="$(id -u):$(id -g)" -e SCRIPT="/task/$sname" isolated-vm bash /vm-inner.sh

log="$2/guest.log"
[ -s "$log" ] || { echo "!! no guest output captured (see $2/console.log)" >&2; exit 1; }
cat "$log"
rc=$(sed -n 's/.*=====TASK-END rc=\([0-9]*\)=====.*/\1/p' "$log" | tail -1)
[ -n "$rc" ] || { echo "!! guest did not finish" >&2; exit 1; }
exit "$rc"
