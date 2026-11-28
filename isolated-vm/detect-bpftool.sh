#!/usr/bin/env bash
# detect-bpftool.sh [--obj <path.o>]
# Boots a fresh guest, injects the eBPF object (run-vm.sh payload) + guest/detect-bpftool.sh,
# and leaves bpftool-verdict.txt in .cache/bpftool-out/out/. Default object is the benign
# write-user test; the gated genuine-rootkit payload drops in via --obj.
set -euo pipefail
export MSYS_NO_PATHCONV=1
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
obj="$root/benign/watched-helpers/write-user/write-user-test/src/self_write_test.bpf.o"
if [ "${1:-}" = "--obj" ]; then obj="${2:?--obj needs a path}"; fi

if [ ! -f "$obj" ]; then
  src="${obj%.o}.c"
  [ -f "$src" ] || { echo "!! no object $obj and no source $src" >&2; exit 64; }
  echo ">> building $(basename "$obj") in Docker (clang -target bpf)..." >&2
  d="$(cd "$(dirname "$src")" && pwd -W 2>/dev/null || pwd)"
  docker run --rm -v "$d:/src" -w /src ubuntu:24.04 bash -c \
    "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq clang >/dev/null && clang -O2 -target bpf -c $(basename "$src") -o $(basename "$obj")"
fi

out="$here/.cache/bpftool-out"
rm -rf "$out"; mkdir -p "$out"
"$here/run-vm.sh" "$here/guest/detect-bpftool.sh" "$out" "$obj"
echo "---- bpftool-verdict.txt ----"
cat "$out/out/bpftool-verdict.txt"
