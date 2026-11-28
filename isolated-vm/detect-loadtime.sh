#!/usr/bin/env bash
# detect-loadtime.sh [--obj <path.o>]
# Load-time helper-ID monitor (candidate #3). Boots a fresh guest, ships the CO-RE monitor (built into
# the image at build time) + the eBPF object via a data ISO (label DETDATA), runs guest/detect-loadtime.sh,
# and leaves loadtime-verdict.txt in .cache/loadtime-out/out/. Default object is the benign write-user test.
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

out="$here/.cache/loadtime-out"
rm -rf "$out"; mkdir -p "$out" "$here/.cache/loadtime-data"
data="$here/.cache/loadtime-data"; rm -rf "$data"/*; cp "$obj" "$data/"
DATA_DIR="$data" WITH_LOADTIME=1 "$here/run-vm.sh" "$here/guest/detect-loadtime.sh" "$out"
echo "---- loadtime-verdict.txt ----"
cat "$out/out/loadtime-verdict.txt"
grep -q '^LOAD_OBSERVED: yes$' "$out/out/loadtime-verdict.txt" \
  || { echo "!! no valid LOAD_OBSERVED verdict (guest reported an error)" >&2; exit 1; }
