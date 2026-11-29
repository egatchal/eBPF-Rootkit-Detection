#!/usr/bin/env bash
# isolated-vm entry point.
#   ./isolated-vm/demo.sh --smoke     # boot a disposable guest, run guest/smoke.sh
#   ./isolated-vm/demo.sh --bpftool [--obj <path>]   # two-axis bpftool detector
#   ./isolated-vm/demo.sh --tracee  [--obj <path>]   # behavioral Tracee detector
#   ./isolated-vm/demo.sh --loadtime [--obj <path>]  # load-time helper-ID monitor (kprobe on check_helper_call)
#   ./isolated-vm/demo.sh --all       # smoke -> bpftool -> tracee -> loadtime on the BENIGN object,
#                                     # then regenerate the benign section of
#                                     # results/live-rootkit-testbed.md from the verdict files
#   KERNEL_CMDLINE="lsm=apparmor,integrity,bpf" ./isolated-vm/demo.sh --deed-smoke
#                                     # deed-driver smoke: boot with the kernel-config axis
#                                     # applied (vm-inner.sh grub-provisioning boot), assert the
#                                     # injected cmdline in /proc/cmdline, then run deed-driver on
#                                     # manifests/smoke.manifest.json (trivial loadable tracepoint)
#                                     # -> .cache/deed-smoke-out/out/smoke-verdict.txt
# Builds the tooling image and caches the Ubuntu 24.04 cloud image on first use.
# Requires Docker with /dev/kvm available (Docker Desktop+WSL2 nested virt, or Linux).
set -euo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"

# Windows form of a path for native tools (docker) that MSYS_NO_PATHCONV=1 keeps
# from converting for us: "$here" stays /c/Users/... and docker fails on it.
# Same helper as run-vm.sh.
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                   (cd "$1" && pwd)    ;;
  esac
}

smoke() {
  local out="$here/.cache/smoke-out"
  rm -rf "$out"; mkdir -p "$out"
  "$here/run-vm.sh" "$here/guest/smoke.sh" "$out"
}

# deed-driver + kernel-config-axis smoke boot. The cmdline is NOT hardcoded here:
# the runner sets it (see usage above) and stages it into the data ISO as
# `expected-cmdline`, so the in-guest assert is data-driven.
deed_smoke() {
  local out="$here/.cache/deed-smoke-out"
  local data="$here/.cache/deed-data"
  local src="$root/variants/_demos/smoke_load.bpf.c"
  local obj="${src%.c}.o"
  local rc
  [ -n "${KERNEL_CMDLINE:-}" ] || {
    echo "!! --deed-smoke needs KERNEL_CMDLINE set (the kernel-config axis under test), e.g.:" >&2
    echo "   KERNEL_CMDLINE='lsm=apparmor,integrity,bpf' $0 --deed-smoke" >&2
    exit 64
  }
  # Image: needs the deed-build stage AND the smoke manifest (rebuild when stale).
  # hostpath: docker needs the Windows form of the build context (MSYS_NO_PATHCONV=1
  # keeps $here in POSIX /c/... form, which the docker daemon cannot use as context).
  if ! docker image inspect isolated-vm >/dev/null 2>&1; then
    echo ">> building isolated-vm image..." >&2
    docker build -t isolated-vm "$(hostpath "$here")"
  elif ! docker run --rm isolated-vm test -f /opt/deed/manifests/smoke.manifest.json; then
    echo ">> isolated-vm image stale (no /opt/deed/manifests/smoke.manifest.json): rebuilding..." >&2
    docker build -t isolated-vm "$(hostpath "$here")"
  fi
  # Fixture object: built in Docker (never on the host); *.o is gitignored.
  if [ ! -f "$obj" ]; then
    echo ">> building $(basename "$obj") in Docker (clang -target bpf)..." >&2
    d="$(cd "$(dirname "$src")" && pwd -W 2>/dev/null || pwd)"
    docker run --rm -v "$d:/src" -w /src ubuntu:24.04 bash -c \
      "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq clang libbpf-dev linux-libc-dev >/dev/null && clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c $(basename "$src") -o $(basename "$obj")"
  fi
  rm -rf "$out" "$data"; mkdir -p "$out" "$data"
  cp "$obj" "$data/"
  printf '%s' "$KERNEL_CMDLINE" > "$data/expected-cmdline"
  echo ">> deed smoke boot (kernel-config axis: KERNEL_CMDLINE='$KERNEL_CMDLINE')" >&2
  # set -e discipline: capture the guest rc (||, not a bare failing command) so the
  # diagnostics below still print when the boot or the verdict check fails.
  rc=0
  KERNEL_CMDLINE="$KERNEL_CMDLINE" DATA_DIR="$data" WITH_DEED=1 \
    "$here/run-vm.sh" "$here/guest/deed-smoke.sh" "$out" || rc=$?
  if [ -s "$out/out/smoke-verdict.txt" ]; then
    echo "---- smoke-verdict.txt ----"
    cat "$out/out/smoke-verdict.txt"
  else
    echo "!! no smoke-verdict.txt returned from the guest (run-vm.sh rc=$rc; see $out/guest.log)" >&2
    rc=1
  fi
  grep -q '^AXIS_CMDLINE: present' "$out/out/smoke-verdict.txt" 2>/dev/null \
    || { echo "!! kernel-config axis NOT applied (see CMDLINE/AXIS lines in the verdict)" >&2; rc=1; }
  grep -q '^DEED_VERIFIED: yes' "$out/out/smoke-verdict.txt" 2>/dev/null \
    || { echo "!! deed-driver did not verify (see smoke-verdict.txt)" >&2; rc=1; }
  if [ "$rc" -eq 0 ]; then echo "DEED_SMOKE_OK"; fi
  return "$rc"
}

# Replace the region between the BENIGN-VALIDATION markers in the record with fresh verdicts.
gen_doc() {
  local doc="$root/results/live-rootkit-testbed.md"
  local bv="$here/.cache/bpftool-out/out/bpftool-verdict.txt"
  local tv="$here/.cache/tracee-out/out/tracee-verdict.txt"
  [ -f "$bv" ] || { echo "!! missing $bv" >&2; return 1; }
  [ -f "$tv" ] || { echo "!! missing $tv" >&2; return 1; }
  grep -q 'BENIGN-VALIDATION:BEGIN' "$doc" \
    || { echo "!! markers missing in $doc" >&2; return 1; }
  local frag="$here/.cache/benign-section.md"
  {
    echo "_Generated by \`./isolated-vm/demo.sh --all\` on $(date -u +%Y-%m-%d) (UTC) from the two verdict files. Object under test: the benign \`benign/watched-helpers/write-user/write-user-test\` program (uses \`bpf_probe_write_user\`). Do not edit by hand._"
    echo
    echo "**bpftool two-axis detector** (\`bpftool-verdict.txt\`):"
    echo
    echo '```'
    grep -E '^(ENUMERABLE|HELPER )' "$bv"
    echo '```'
    echo
    echo "**Tracee behavioral detector** (\`tracee-verdict.txt\`):"
    echo
    echo '```'
    grep -E '^(SIGNATURE_TRIPPED|POSITIVE_CONTROL|BASELINE_NOISE|EXCLUDED_SIGS|SECURITY_BPF_EVENTS|TRACEE_READY):' "$tv" | sed 's/[[:space:]]*$//'
    echo '```'
  } > "$frag"
  awk -v frag="$frag" '
    /BENIGN-VALIDATION:BEGIN/ { print; while ((getline l < frag) > 0) print l; skip=1; next }
    /BENIGN-VALIDATION:END/   { skip=0 }
    !skip { print }
  ' "$doc" > "$doc.tmp" && mv "$doc.tmp" "$doc"
  echo ">> regenerated benign section of results/live-rootkit-testbed.md"
}

case "${1:---smoke}" in
  --smoke) smoke ;;
  --deed-smoke) deed_smoke ;;
  --bpftool)
    shift
    "$here/detect-bpftool.sh" "$@"
    ;;
  --tracee)
    shift
    "$here/detect-tracee.sh" "$@"
    ;;
  --loadtime)
    shift
    "$here/detect-loadtime.sh" "$@"
    ;;
  --all)
    smoke
    "$here/detect-bpftool.sh"
    "$here/detect-tracee.sh"
    "$here/detect-loadtime.sh"
    gen_doc
    ;;
  *) echo "usage: $0 [--smoke|--deed-smoke (needs KERNEL_CMDLINE)|--bpftool [--obj <path>]|--tracee [--obj <path>]|--loadtime [--obj <path>]|--all]" >&2; exit 64 ;;
esac
