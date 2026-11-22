#!/usr/bin/env bash
# bpftool detector demo — loads one eBPF .o into the (WSL2) kernel and dumps its
# translated bytecode so you can SEE the helper `call`s, the same evidence the
# ebpfkit-monitor static scan produces, but from the live/loaded view.
#
# Turnkey: builds the image on first use, mounts bpffs inside a privileged
# container, loads the sample, dumps xlated, and greps for helper calls.
#
# Usage:
#   ./demo.sh                                   # defaults to the write-user benign sample
#   ./demo.sh ../../benign/self-watchdog/src/self_watchdog.bpf.o
#   ./demo.sh <path-to.o>
#
# Requires: Docker running (Docker Desktop on Windows shares the WSL2 kernel).
set -euo pipefail

export MSYS_NO_PATHCONV=1   # keep MSYS/Git-Bash from mangling container paths

# Host path for `docker -v`: Windows path under MSYS/Git-Bash, POSIX elsewhere.
# Same translation the top-level demo.sh uses, so this runs in Docker from any
# shell (Git-Bash, WSL, native Linux) — not only from inside WSL.
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
default_sample="$here/../../benign/write-user-test/src/self_write_test.bpf.o"
obj="${1:-$default_sample}"

if [ ! -f "$obj" ]; then
  echo "!! sample not found: $obj" >&2
  echo "   (compile a benign case first, e.g. in benign/write-user-test/src/)" >&2
  exit 1
fi
objdir="$(hostpath "$(dirname "$obj")")"
objname="$(basename "$obj")"

if ! docker image inspect bpftool-detector >/dev/null 2>&1; then
  echo ">> building bpftool-detector image..." >&2
  docker build -t bpftool-detector "$here"
fi

echo ">> loading $objname into the kernel and dumping translated bytecode..." >&2
# --privileged + bpffs so a kprobe/tracepoint prog can be loaded & pinned, then dumped.
docker run --rm --privileged -v "$objdir:/samples:ro" --entrypoint sh bpftool-detector -c '
  set -e
  mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
  rm -rf /sys/fs/bpf/demo
  if bpftool prog loadall "/samples/'"$objname"'" /sys/fs/bpf/demo 2>/tmp/err; then
    echo "=== bpftool prog show ==="
    bpftool prog show pinned /sys/fs/bpf/demo/* 2>/dev/null || bpftool prog show
    echo
    echo "=== bpftool prog dump xlated (helper calls visible as #<id>/name) ==="
    for p in /sys/fs/bpf/demo/*; do bpftool prog dump xlated pinned "$p"; done
  else
    echo "!! load/verify failed (this is itself a data point):"
    cat /tmp/err
    echo
    echo "   Some helpers (e.g. bpf_override_return) need CONFIG_FUNCTION_ERROR_INJECTION"
    echo "   in the running kernel to load. Try a sample that uses probe_read/write_user."
    exit 2
  fi
'
echo
echo ">> Compare: the helper names printed above are the same ones ebpfkit-monitor reports statically." >&2
