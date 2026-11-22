#!/usr/bin/env bash
# Extract go-bindata-embedded eBPF objects from a project's pkg/assets/probe.go,
# in an ISOLATED container, without compiling or running that project.
#
# Usage:
#   ./extract.sh <path/to/probe.go> <out-dir> [asset-name ...]
# Example (ebpfkit):
#   ./extract.sh ../../rootkits/ebpfkit/pkg/assets/probe.go \
#                ../../rootkits/ebpfkit/extracted /main.o /bootstrap.o
#
# Default asset names if none given: /main.o /bootstrap.o
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
probe="${1:?path to probe.go required}"
outdir="${2:?output dir required}"
shift 2
assets=("$@"); [ ${#assets[@]} -eq 0 ] && assets=(/main.o /bootstrap.o)

mkdir -p "$outdir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cp "$here/main.go" "$here/go.mod" "$work/"
# Copy the project's data file and flip its package to `main`.
sed 's/^package .*/package main/' "$probe" > "$work/probe.go"

workW="$(cd "$work" && pwd -W 2>/dev/null || pwd)"
outW="$(cd "$outdir" && pwd -W 2>/dev/null || pwd)"

MSYS_NO_PATHCONV=1 docker run --rm \
  -v "$workW:/src:ro" -v "$outW:/out" \
  golang:1.18-bullseye \
  sh -c "cp -r /src /b && cd /b && go run . $(printf '%q ' "${assets[@]}") && cp *.o /out/"

echo "done -> $outdir"
ls -la "$outdir"/*.o
