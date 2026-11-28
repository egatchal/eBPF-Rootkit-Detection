#!/usr/bin/env bash
# naive-helper-scan demo — scans one eBPF .o with the minimal helper-ID baseline.
# Reuses the static-helper-scan Docker image purely for its llvm-objdump (builds it on first
# use if absent); the RULES come from this directory's scan.sh, mounted in.
#   ./demo.sh <path-to.o>
set -euo pipefail
export MSYS_NO_PATHCONV=1
hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;; *) (cd "$1" && pwd) ;; esac; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
obj="${1:?usage: ./demo.sh <path-to.o>}"
[ -f "$obj" ] || { echo "!! not found: $obj" >&2; exit 1; }
objdir="$(hostpath "$(dirname "$obj")")"

if ! docker image inspect static-helper-scan >/dev/null 2>&1; then
  echo ">> building llvm image (reusing static-helper-scan/Dockerfile)..." >&2
  docker build -t static-helper-scan "$here/../static-helper-scan"
fi
docker run --rm \
  -v "$objdir:/samples:ro" \
  -v "$(hostpath "$here")/scan.sh:/naive-scan.sh:ro" \
  --entrypoint sh static-helper-scan /naive-scan.sh "/samples/$(basename "$obj")"
