#!/usr/bin/env bash
# ebpfkit-tiers demo — builds the image on first use, scans one eBPF .o at four tiers.
# Pure static: no kernel, no root, no VM. Runs from Git-Bash, WSL, or Linux.
#   ./demo.sh                      # default: ../fixtures/demo.bpf.o
#   ./demo.sh <path-to.o>
set -euo pipefail
export MSYS_NO_PATHCONV=1

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ctx="$(cd "$here/.." && pwd)"                       # build context = detectors/
obj="${1:-$here/../fixtures/demo.bpf.o}"
[ -f "$obj" ] || { echo "!! not found: $obj" >&2; exit 1; }
objdir="$(hostpath "$(dirname "$obj")")"

if ! docker image inspect ebpfkit-tiers >/dev/null 2>&1; then
  echo ">> building ebpfkit-tiers image..." >&2
  docker build -t ebpfkit-tiers -f "$here/Dockerfile" "$ctx"
fi
docker run --rm -v "$objdir:/samples:ro" ebpfkit-tiers "/samples/$(basename "$obj")"
