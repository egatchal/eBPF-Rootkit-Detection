#!/usr/bin/env bash
# isolated-vm entry point.
#   ./isolated-vm/demo.sh --smoke     # boot a disposable guest, run guest/smoke.sh
#   ./isolated-vm/demo.sh --bpftool [--obj <path>]   # two-axis bpftool detector
# Builds the tooling image and caches the Ubuntu 24.04 cloud image on first use.
# Requires Docker with /dev/kvm available (Docker Desktop+WSL2 nested virt, or Linux).
set -euo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

case "${1:---smoke}" in
  --smoke)
    out="$here/.cache/smoke-out"
    rm -rf "$out"; mkdir -p "$out"
    "$here/run-vm.sh" "$here/guest/smoke.sh" "$out"
    ;;
  --bpftool)
    shift
    "$here/detect-bpftool.sh" "$@"
    ;;
  --tracee)
    shift
    "$here/detect-tracee.sh" "$@"
    ;;
  *) echo "usage: $0 [--smoke|--bpftool [--obj <path>]|--tracee [--obj <path>]]" >&2; exit 64 ;;
esac
