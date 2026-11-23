#!/usr/bin/env bash
# demo.sh — one-command before/after proof that a loaded eBPF program can make a
# victim's read() return attacker-chosen bytes while the file on disk is unchanged.
#
# Builds the image on first use and runs it --privileged on the live (WSL2) kernel.
# Everything is baked into the image, so there are no host bind-mounts and this runs
# in Docker from Git-Bash, WSL, or Linux.
#
#   ./demo.sh                 # reference falsifier (Pair A original)
#   ./demo.sh /variant.bpf.o  # once a variant exists, point the loader at it
#
# Requires: Docker running (Docker Desktop on Windows shares the WSL2 kernel).
set -euo pipefail
export MSYS_NO_PATHCONV=1

# Docker-friendly path for the build context: Windows path under MSYS/Git-Bash.
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here="$(hostpath "$(dirname "${BASH_SOURCE[0]}")")"
obj_arg="${1:-}"

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

if ! docker image inspect falsify-harness >/dev/null 2>&1; then
  echo ">> building falsify-harness image (first use)..." >&2
  docker build -t falsify-harness "$here" >/dev/null
fi

# --privileged: load eBPF + probe_write_user + attach tracepoints on the live kernel.
exec docker run --rm --privileged falsify-harness $obj_arg
