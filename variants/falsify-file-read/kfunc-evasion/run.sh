#!/usr/bin/env bash
# run.sh — build + run the kfunc parser-poison evasion demo. Docker only, no host
# installs. Test 3 (verifier load) runs --privileged on the live WSL2 kernel.
#
#   ./run.sh
set -euo pipefail
export MSYS_NO_PATHCONV=1

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(hostpath "$here_dir/../../..")"
dockerfile="$root/variants/falsify-file-read/kfunc-evasion/Dockerfile"

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

echo ">> building kfunc-evasion image (first use pulls Go + clang)..." >&2
docker build -t kfunc-evasion -f "$dockerfile" "$root" >/dev/null

exec docker run --rm --privileged kfunc-evasion
