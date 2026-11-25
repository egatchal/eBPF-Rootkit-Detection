#!/usr/bin/env bash
# build.sh — compile bad-bpf's eBPF objects into mal/bad-bpf/ for the detector matrix.
#
#   ./rootkits/bad-bpf/build.sh
#
# What it does (Docker only, no host installs, no rootkit executed):
#   1. build a clang/llvm/libbpf/bpftool image (rootkits/bad-bpf/Dockerfile)
#   2. in a container: shallow-fetch bad-bpf pinned to a known commit,
#      generate vmlinux.h from the Docker kernel's BTF, and clang-compile each
#      src/*.bpf.c -> *.bpf.o (kernel-side objects only; the userspace loaders
#      are NOT built and nothing is run)
#   3. drop the 7 objects into mal/bad-bpf/ , where test-suite.sh auto-collects
#      them under MALICIOUS.
#
# Only the kernel-side ELF is produced; this is static-analysis prep. Loading any
# of these live is the gated operator step (isolated VM only) — see rootkits/README.md.
#
# Requires: Docker, and a Docker kernel that exposes /sys/kernel/btf/vmlinux
# (Docker Desktop does). Runs from Git-Bash, WSL, or Linux.
set -euo pipefail
export MSYS_NO_PATHCONV=1

# Upstream: https://github.com/pathtofile/bad-bpf  (pinned for reproducibility)
BADBPF_REPO="https://github.com/pathtofile/bad-bpf.git"
BADBPF_COMMIT="0fd3cd0bd4f3c1e6488a63d1e273bb7c36fa58d7"

here_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here_dir/../.." && pwd)"
out_dir="$root/mal/bad-bpf"

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

echo ">> building bad-bpf toolchain image (first use pulls clang + libbpf)..." >&2
docker build -t bad-bpf-build "$(hostpath "$here_dir")" >/dev/null

mkdir -p "$out_dir"

echo ">> compiling bad-bpf objects (clone pinned @ ${BADBPF_COMMIT:0:12}, gen vmlinux.h, clang -target bpf)..." >&2
docker run --rm -i \
  -e REPO="$BADBPF_REPO" -e COMMIT="$BADBPF_COMMIT" \
  -v /sys/kernel/btf:/btf:ro \
  -v "$(hostpath "$out_dir")":/out \
  bad-bpf-build sh -s <<'INNER'
set -e
test -r /btf/vmlinux || { echo "!! /sys/kernel/btf/vmlinux not available in the Docker kernel; cannot generate vmlinux.h" >&2; exit 1; }

# Shallow-fetch exactly the pinned commit.
mkdir -p /tmp/bad-bpf && cd /tmp/bad-bpf && git init -q
git remote add origin "$REPO"
git fetch -q --depth 1 origin "$COMMIT"
git checkout -q FETCH_HEAD
cd src

# CO-RE needs vmlinux.h; derive it from the running Docker kernel's BTF.
bpftool btf dump file /btf/vmlinux format c > vmlinux.h

n=0
for f in *.bpf.c; do
  o="/out/${f%.c}.o"
  clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c "$f" -o "$o"
  echo "   built $(basename "$o")"
  n=$((n+1))
done
echo ">> compiled $n objects into mal/bad-bpf/"
INNER

echo ">> done. objects:" >&2
ls -1 "$out_dir"/*.bpf.o
cat <<EOF

Next:
  # scan them with a static detector (no VM, nothing is run):
  ./isolated-vm/test.sh static-scan mal/bad-bpf/writeblocker.bpf.o
  # or run the whole grouped benign-vs-malicious summary:
  ./isolated-vm/run-detectors.sh --detector static-scan
EOF
