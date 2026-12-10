#!/usr/bin/env bash
# Run the ebpfkit-monitor detector on a single eBPF ELF object.
# Usage: ./analyze.sh <path-to.o> [ebpfkit-monitor args...]
#   default command is `report`; override by passing args, e.g.
#   ./analyze.sh prog.o prog --helper BpfProbeWriteUser
set -euo pipefail

if [ $# -lt 1 ]; then
  echo "usage: $0 <path-to.o> [ebpfkit-monitor args...]" >&2
  exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
obj="$1"; shift
objdir="$(cd "$(dirname "$obj")" && pwd)"
objname="$(basename "$obj")"

# Build image if missing.
if ! docker image inspect ebpfkit-monitor >/dev/null 2>&1; then
  echo ">> building ebpfkit-monitor image..." >&2
  docker build -t ebpfkit-monitor "$here"
fi

if [ $# -eq 0 ]; then
  set -- report --asset "/samples/$objname"
else
  # Append the mounted path so callers don't repeat it.
  set -- "$@" --asset "/samples/$objname"
fi

exec docker run --rm -v "$objdir:/samples:ro" ebpfkit-monitor "$@"
