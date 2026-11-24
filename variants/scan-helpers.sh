#!/usr/bin/env bash
# scan-helpers.sh — build + run the static helper-set scanner across the candidate
# technique objects for hide-dirent and hide-from-read. Docker only, no privilege,
# no host installs. Runs from Git-Bash, WSL, or Linux.
#
#   ./scan-helpers.sh
#
# Shows, per technique, which WATCHED helper (BpfProbeWriteUser / BpfOverrideReturn)
# its compiled object emits — the evidence that the wall generalizes. The detector
# binary and all technique objects are baked into the image (no bind-mounts); the
# build context is the repo root (a repo-root .dockerignore keeps it small).
set -euo pipefail
export MSYS_NO_PATHCONV=1

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(hostpath "$here_dir/..")"
dockerfile="$root/variants/_analysis/Dockerfile"

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

echo ">> building variant-helper-scan image (first use pulls Go + clang)..." >&2
docker build -t variant-helper-scan -f "$dockerfile" "$root" >/dev/null

exec docker run --rm variant-helper-scan
