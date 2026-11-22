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

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="aquasec/tracee:latest"
SECONDS_RUN=25
load_obj=""
if [ "${1:-}" = "--load" ]; then load_obj="${2:?--load needs a path to a .o}"; fi

echo ">> checking kernel BTF (Tracee uses CO-RE)..." >&2
docker run --rm -v /sys/kernel/btf:/host-btf:ro alpine:3.20 \
  sh -c '[ -f /host-btf/vmlinux ] && echo "   BTF present" || echo "   !! no /sys/kernel/btf/vmlinux — Tracee may need a BTFHUB blob for this kernel"' >&2 || true

echo ">> running Tracee for ${SECONDS_RUN}s, filtering for eBPF/bpf events..." >&2
echo "   (events: security_bpf, security_bpf_prog, bpf_attach, and the bpf syscall)" >&2

# Start tracee in the background capturing bpf-related events as JSON.
cid=$(docker run -d --rm --privileged --pid=host \
  -v /sys/kernel/debug:/sys/kernel/debug:rw \
  -v /sys/kernel/btf:/sys/kernel/btf:ro \
  -v /lib/modules:/lib/modules:ro \
  "$IMAGE" \
  --output json \
  --events security_bpf,security_bpf_prog,bpf_attach \
  2>/dev/null) || { echo "!! failed to start Tracee (is Docker up? image pullable?)" >&2; exit 1; }

# Optionally load a sample mid-capture so Tracee sees the load event.
if [ -n "$load_obj" ] && [ -f "$load_obj" ]; then
  sleep 5
  echo ">> loading $(basename "$load_obj") so Tracee can observe it..." >&2
  objdir="$(cd "$(dirname "$load_obj")" && pwd)"; objname="$(basename "$load_obj")"
  docker image inspect bpftool-detector >/dev/null 2>&1 || docker build -t bpftool-detector "$here/../bpftool" >/dev/null
  docker run --rm --privileged -v "$objdir:/samples:ro" --entrypoint sh bpftool-detector -c \
    'mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true; rm -rf /sys/fs/bpf/d; bpftool prog loadall "/samples/'"$objname"'" /sys/fs/bpf/d 2>/dev/null || true' || true
fi

sleep "$SECONDS_RUN"
echo "=== Tracee eBPF/bpf events seen ===" >&2
docker logs "$cid" 2>/dev/null | grep -Ei 'bpf' || echo "(no bpf events captured in window)"
docker stop "$cid" >/dev/null 2>&1 || true
