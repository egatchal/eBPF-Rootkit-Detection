#!/usr/bin/env bash
# Build baseline rootkit eBPF objects for STATIC/detector analysis (compile only; nothing is run).
set +e
export MSYS_NO_PATHCONV=1
# Repo root derived from this script's location, so it runs on any clone.
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO" || { echo "cannot cd to repo"; exit 1; }

echo "=== [1/2] bad-bpf ==="
if [ -x ./rootkits/bad-bpf/build.sh ]; then
  ./rootkits/bad-bpf/build.sh
else
  echo "(no rootkits/bad-bpf/build.sh)"
fi

echo "=== [2/2] TripleCross kit.bpf.o ==="
mkdir -p mal/triplecross
rm -rf "$HOME/tc"
git clone --depth 1 https://github.com/h3xduck/TripleCross "$HOME/tc" || { echo "clone failed"; }
docker run --rm \
  -v "$HOME/tc:/s" \
  -v "$REPO/mal/triplecross:/o" \
  ubuntu:24.04 bash -c '
    apt-get update -qq && apt-get install -y -qq clang llvm libbpf-dev >/dev/null 2>&1 && \
    clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -mllvm -bpf-stack-size=16384 \
      -I /s/src/ebpf/include -c /s/src/ebpf/kit.bpf.c -o /o/kit.bpf.o && echo "TC_BUILD_OK"
  '

echo "=== built objects ==="
ls -l mal/bad-bpf/*.bpf.o 2>/dev/null || echo "(no bad-bpf objects)"
ls -l mal/triplecross/kit.bpf.o 2>/dev/null || echo "(no triplecross object)"
echo "=== DONE ==="
