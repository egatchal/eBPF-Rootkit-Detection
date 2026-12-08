#!/usr/bin/env bash
# build.sh — compile hide_ebpf's kernel-side eBPF object(s) into mal/hide_ebpf/ for STATIC analysis.
# Docker only; nothing is executed. hide_ebpf: hide files from getdents64 (bpf_probe_write_user).
# Upstream: https://github.com/alex0x90/hide_ebpf.git (pinned @ 7d5798d). Live loading is the gated operator step (isolated VM only).
set -euo pipefail
export MSYS_NO_PATHCONV=1
hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W);; *) (cd "$1" && pwd);; esac; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
out="$root/mal/hide_ebpf"; mkdir -p "$out"
docker version >/dev/null 2>&1 || { echo "!! Docker not running" >&2; exit 1; }
# reuse the shared toolchain image (clang/llvm/libbpf/bpftool/git); defined in rootkits/bad-bpf/Dockerfile
docker image inspect baseline-build >/dev/null 2>&1 || docker build -t baseline-build "$(hostpath "$root/rootkits/bad-bpf")" >/dev/null
docker run --rm -v /sys/kernel/btf:/btf:ro -v "$(hostpath "$out")":/out baseline-build sh -c '
  set -e
  bpftool btf dump file /btf/vmlinux format c > /tmp/vmlinux.h
  git clone -q --depth 1 "https://github.com/alex0x90/hide_ebpf.git" /tmp/s && cd /tmp/s
  git fetch -q --depth 1 origin "7d5798d" 2>/dev/null && git checkout -q "7d5798d" 2>/dev/null || echo "   (default branch HEAD $(git rev-parse --short HEAD))"
  cd .; cp /tmp/vmlinux.h .
  for f in filter_getdents64.bpf.c; do clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c "$f" -o "/out/${f%.c}.o" && echo "   built ${f%.c}.o"; done
'
echo ">> done: mal/hide_ebpf/" >&2; ls -1 "$out"/*.o
