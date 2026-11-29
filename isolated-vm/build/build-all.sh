#!/usr/bin/env bash
# build-all.sh — build every variants/**/*.bpf.c to its adjacent *.bpf.o, in Docker.
# No host toolchain (memory: one-docker-environment); runs from Git-Bash, WSL, or Linux.
#
# Flags are the loadable-corpus compile contract, kept identical for pre- and
# post-rewrite sources so static verdicts stay comparable:
#   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I<dir-with-vmlinux-local.h>
# (the -I adds this build/ dir to the search path; pre-rewrite sources do not use it,
#  post-rewrite ones `#include "vmlinux-local.h"` from here — see gen-vmlinux.sh).
#
# Output: one line per fixture, `BUILD ok <fixture-path>` / `BUILD fail <fixture-path>`,
# plus the compiler stderr for each failure. Exit non-zero if any fixture failed.
# The .bpf.o files are gitignored (*.o); only sources and scripts are committed.
set -euo pipefail
export MSYS_NO_PATHCONV=1

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # isolated-vm/build
root="$(hostpath "$here/../..")"                        # repo root

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

# Same toolchain the corpus reproduce in results/full-corpus-scan.md uses:
# debian:12-slim + apt clang/llvm/libbpf-dev (headers for the fixtures that
# `#include <linux/bpf.h>` / `<bpf/bpf_helpers.h>`). --rm keeps it ephemeral;
# apt re-runs per invocation (no local toolchain, no dedicated image).
docker run --rm -v "$root:/w" -w /w debian:12-slim sh -c '
set -u
echo ">> installing clang/llvm (apt, ephemeral container)..." >&2
apt-get update -qq >/dev/null 2>&1 || { echo "!! apt-get update failed" >&2; exit 1; }
apt-get install -y -qq --no-install-recommends clang llvm libbpf-dev >/dev/null 2>&1 \
  || { echo "!! apt-get install clang llvm libbpf-dev failed" >&2; exit 1; }

fail=0
n_ok=0; n_fail=0
for c in $(find variants -name "*.bpf.c" | sort); do
  o="${c%.c}.o"
  # 1st attempt: the contract flags (-I adds this build/ dir, which holds vmlinux-local.h).
  # Retry adds the arch include path for the fixtures whose UAPI includes need it
  # (same fallback as the reproduce block in results/full-corpus-scan.md).
  if   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/w/isolated-vm/build \
            -c "$c" -o "$o" 2>/tmp/clang.err \
     || clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/w/isolated-vm/build \
            -I/usr/include/x86_64-linux-gnu -c "$c" -o "$o" 2>>/tmp/clang.err; then
    echo "BUILD ok $c"
    n_ok=$((n_ok+1))
  else
    echo "BUILD fail $c"
    sed "s|^|    |" /tmp/clang.err >&2
    n_fail=$((n_fail+1))
    fail=1
  fi
done
echo "summary: $n_ok ok, $n_fail failed" >&2
exit $fail'