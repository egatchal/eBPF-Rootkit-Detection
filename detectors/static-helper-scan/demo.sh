#!/usr/bin/env bash
# static-helper-scan demo — builds the image on first use, scans one eBPF .o.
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
obj="${1:-$here/../fixtures/demo.bpf.o}"
[ -f "$obj" ] || { echo "!! not found: $obj" >&2; exit 1; }
objdir="$(hostpath "$(dirname "$obj")")"

if ! docker image inspect static-helper-scan >/dev/null 2>&1; then
  echo ">> building static-helper-scan image..." >&2
  docker build -t static-helper-scan "$here"
fi
# forward the opt-in D3 hardening toggles (unset => stays at D2)
docker run --rm \
  -e D3 -e D3_PROGTYPE -e D3_OUTPUT -e D3_KREAD -e D3_KFUNC \
  -v "$objdir:/samples:ro" static-helper-scan "/samples/$(basename "$obj")"
