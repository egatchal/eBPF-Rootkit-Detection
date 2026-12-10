#!/usr/bin/env bash
# Regenerate all paper figures in Docker (no host Python needed).
#   ./render.sh
# Reads data/*.csv + *.py, writes out/*.pdf and out/*.png.
set -euo pipefail
export MSYS_NO_PATHCONV=1
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W);; *) (cd "$1" && pwd);; esac }

winhere="$(hostpath "$here")"
docker build -t ebpf-figures "$winhere" >/dev/null
docker run --rm -v "$winhere:/figures" ebpf-figures
echo "Figures written to $here/out/"
