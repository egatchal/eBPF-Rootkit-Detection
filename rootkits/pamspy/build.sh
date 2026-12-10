#!/usr/bin/env bash
# build.sh — compile pamspy's kernel-side eBPF object(s) into mal/pamspy/ for STATIC analysis.
# Docker only; nothing is executed. pamspy: credential exfil via bpf_probe_read_user (uretprobe on pam_get_authtok).
# Upstream: https://github.com/citronneur/pamspy.git (pinned @ 4361794). Live loading is the gated operator step (isolated VM only).
set -euo pipefail
export MSYS_NO_PATHCONV=1
hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W);; *) (cd "$1" && pwd);; esac; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
out="$root/mal/pamspy"; mkdir -p "$out"
docker version >/dev/null 2>&1 || { echo "!! Docker not running" >&2; exit 1; }
# reuse the shared toolchain image (clang/llvm/libbpf/bpftool/git); defined in rootkits/bad-bpf/Dockerfile
docker image inspect baseline-build >/dev/null 2>&1 || docker build -t baseline-build "$(hostpath "$root/rootkits/bad-bpf")" >/dev/null
docker run --rm -v /sys/kernel/btf:/btf:ro -v "$(hostpath "$out")":/out baseline-build sh -c '
  set -e
  bpftool btf dump file /btf/vmlinux format c > /tmp/vmlinux.h
  git clone -q --depth 1 "https://github.com/citronneur/pamspy.git" /tmp/s && cd /tmp/s
  git fetch -q --depth 1 origin "4361794" 2>/dev/null && git checkout -q "4361794" 2>/dev/null || echo "   (default branch HEAD $(git rev-parse --short HEAD))"
  cd src; cp /tmp/vmlinux.h .
  for f in pamspy.bpf.c; do clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I. -c "$f" -o "/out/${f%.c}.o" && echo "   built ${f%.c}.o"; done
'
echo ">> done: mal/pamspy/" >&2; ls -1 "$out"/*.o
