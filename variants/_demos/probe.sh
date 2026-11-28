#!/usr/bin/env bash
# probe.sh — build + run the kfunc blind-spot demo. Docker only, no host installs,
# no privilege (static analysis). Runs from Git-Bash, WSL, or Linux.
#
#   ./probe.sh
#
# Shows that a single kfunc call makes an eBPF object unanalyzable by the static
# helper-based detector (ebpfkit-monitor). Detector + compiled object are baked
# into the image; build context is the repo root (repo-root .dockerignore keeps it
# small).
set -euo pipefail
export MSYS_NO_PATHCONV=1

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(hostpath "$here_dir/../..")"
dockerfile="$root/variants/kfunc-blindspot/Dockerfile"

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

echo ">> building kfunc-blindspot image (first use pulls Go + clang)..." >&2
docker build -t kfunc-blindspot -f "$dockerfile" "$root" >/dev/null

exec docker run --rm kfunc-blindspot
