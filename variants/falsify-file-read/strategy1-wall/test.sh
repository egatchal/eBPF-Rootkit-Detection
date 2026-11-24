#!/usr/bin/env bash
# test.sh — build + run the Strategy 1 "wall" tests. Docker only; nothing is
# installed on the host. Runs from Git-Bash, WSL, or Linux.
#
#   ./test.sh
#
# Proves, on the live (WSL2) kernel via Docker Desktop:
#   Test 1: eBPF cannot write kernel memory to redirect a read (verifier wall).
#   Test 2: the seq content-injection helpers are UNFLAGGED by the detector.
#
# Test 1 needs --privileged (it loads eBPF on the live kernel). The detector
# binary and both compiled objects are baked into the image, so there are no
# host bind-mounts. The build context is the repo root (the image needs both the
# detector source and this directory); a repo-root .dockerignore keeps it small.
set -euo pipefail
export MSYS_NO_PATHCONV=1

# Docker-friendly host path (Windows path under MSYS/Git-Bash; native elsewhere).
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(hostpath "$here_dir/../../..")"
dockerfile="$root/variants/falsify-file-read/strategy1-wall/Dockerfile"

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

echo ">> building strategy1-wall image (first use pulls Go + clang; a few minutes)..." >&2
docker build -t strategy1-wall -f "$dockerfile" "$root" >/dev/null

# --privileged: Test 1 loads eBPF on the live kernel and mounts bpffs.
exec docker run --rm --privileged strategy1-wall
