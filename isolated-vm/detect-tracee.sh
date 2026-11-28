#!/usr/bin/env bash
# detect-tracee.sh [--obj <path.o>]
# Boots a fresh guest, ships Tracee (baked into the image at build time) + the eBPF object
# via a data ISO (label DETDATA), runs guest/detect-tracee.sh, and leaves tracee-verdict.txt
# in .cache/tracee-out/out/. Default object is the benign write-user test; the gated
# genuine-rootkit payload drops in via --obj.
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

out="$here/.cache/tracee-out"
rm -rf "$out"; mkdir -p "$out" "$here/.cache/tracee-data"
data="$here/.cache/tracee-data"; rm -rf "$data"/*; cp "$obj" "$data/"
DATA_DIR="$data" WITH_TRACEE=1 "$here/run-vm.sh" "$here/guest/detect-tracee.sh" "$out"
echo "---- tracee-verdict.txt ----"
cat "$out/out/tracee-verdict.txt"
grep -q '^SIGNATURE_TRIPPED: \(yes\|no\)$' "$out/out/tracee-verdict.txt" \
  || { echo "!! no valid SIGNATURE_TRIPPED verdict (guest reported an error)" >&2; exit 1; }
