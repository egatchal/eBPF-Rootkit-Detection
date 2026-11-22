#!/usr/bin/env bash
# Tracee detector demo — runtime/behavioral. Runs Aqua's Tracee and watches for
# eBPF-related activity (program loads, bpf() syscalls, the bpf_probe_write_user
# path) so you can see a BEHAVIORAL detector react, in contrast to the static
# helper scans.
#
# Two modes:
#   ./demo.sh                 # run tracee ~25s, print any eBPF/bpf events it sees
#   ./demo.sh --load <.o>     # same, but also load that object mid-capture so
#                             # tracee observes the bpf program-load event
#
# Requires: Docker running. Tracee needs a privileged container and kernel BTF
# (CO-RE). WSL2 6.6 may lack /sys/kernel/btf/vmlinux; the script checks and warns.
set -euo pipefail

# Keep MSYS/Git-Bash from mangling container paths. Critical here: the absolute
# in-VM paths below (/sys/kernel/btf, /sys/kernel/debug, /lib/modules) would be
# rewritten to C:/Program Files/Git/... under Git-Bash without this, so the
# demo would only have worked from inside WSL. With it, this runs in Docker
# from any shell.
export MSYS_NO_PATHCONV=1

# Host path for `docker -v`: Windows path under MSYS/Git-Bash, POSIX elsewhere.
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="aquasec/tracee:latest"
SECONDS_RUN=25
load_obj=""
if [ "${1:-}" = "--load" ]; then load_obj="${2:?--load needs a path to a .o}"; fi

echo ">> checking kernel BTF (Tracee uses CO-RE)..." >&2
docker run --rm -v /sys/kernel/btf:/host-btf:ro alpine:3.20 \
  sh -c '[ -f /host-btf/vmlinux ] && echo "   BTF present" || echo "   !! no /sys/kernel/btf/vmlinux — Tracee may need a BTFHUB blob for this kernel"' >&2 || true

echo ">> running Tracee for ${SECONDS_RUN}s, filtering for eBPF/bpf events..." >&2
echo "   (event: security_bpf — the LSM hook on every bpf() syscall)" >&2

# Start tracee in the background capturing the bpf() syscall event as JSON.
# NOTE: `-v /etc/os-release:/etc/os-release-host:ro` is REQUIRED — Tracee reads
# the host os-release for CO-RE; without it Tracee prints a LIBBPFGO_OSRELEASE
# error and exits immediately (the cause of the earlier empty capture).
cid=$(docker run -d --rm --privileged --pid=host \
  -v /etc/os-release:/etc/os-release-host:ro \
  -v /sys/kernel/debug:/sys/kernel/debug:rw \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /lib/modules:/lib/modules:ro \
  "$IMAGE" \
  --output json \
  --events security_bpf \
  2>/dev/null) || { echo "!! failed to start Tracee (is Docker up? image pullable?)" >&2; exit 1; }

# Optionally load a sample mid-capture so Tracee sees the load event.
if [ -n "$load_obj" ] && [ -f "$load_obj" ]; then
  # Wait until Tracee has armed its probes before loading, else the load races
  # ahead of capture (a fixed `sleep 5` was too short on cold start).
  echo ">> waiting for Tracee to arm its probes..." >&2
  for _ in $(seq 1 30); do
    docker logs "$cid" 2>&1 | grep -qi "started tracee" && break
    sleep 1
  done
  echo ">> loading $(basename "$load_obj") so Tracee can observe it..." >&2
  objdir="$(hostpath "$(dirname "$load_obj")")"; objname="$(basename "$load_obj")"
  docker image inspect bpftool-detector >/dev/null 2>&1 || docker build -t bpftool-detector "$here/../bpftool" >/dev/null
  docker run --rm --privileged -v "$objdir:/samples:ro" --entrypoint sh bpftool-detector -c \
    'mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true; rm -rf /sys/fs/bpf/d; bpftool prog loadall "/samples/'"$objname"'" /sys/fs/bpf/d 2>/dev/null || true' || true
fi

sleep "$SECONDS_RUN"
echo "=== Tracee security_bpf events seen ===" >&2
n=$(docker logs "$cid" 2>/dev/null | grep -c '"eventName":"security_bpf"' || true)
echo "security_bpf events captured: ${n:-0}"
docker logs "$cid" 2>/dev/null | grep '"eventName":"security_bpf"' | head -2
echo
echo "Note: security_bpf is a raw LSM event on EVERY bpf() syscall — it fires for"
echo "the benign load just as it would for a rootkit's. Distinguishing the two is"
echo "the job of Tracee's named SIGNATURES, not this event; none of the benign"
echo "cases trip a signature. See detectors/tracee/README.md."
docker stop "$cid" >/dev/null 2>&1 || true
