#!/usr/bin/env bash
# demo.sh — one-command walkthrough of the static helper-based detection pipeline.
#
# For each benign case it: compiles the .o if missing (container clang, no local
# toolchain needed), runs the ebpfkit-monitor static detector, and reports whether
# the case's flagged helper is present (FLAGGED = false positive) or absent.
#
# This is the convention-matching entry point (cf. Trace-of-the-Times' demo.sh):
# fixed params, reproducible, prints a results table. It covers the STATIC
# detector only. The "visible before/after effect" demo (loading a variant and
# watching a victim read() return falsified bytes) needs the WSL2 load+attach
# harness, which is not built yet — see variants/falsify-file-read/.
#
# Usage:  ./demo.sh
# Requires: Docker running (Docker Desktop on Windows is fine).
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export MSYS_NO_PATHCONV=1   # keep MSYS/Git-Bash from mangling container paths

# Host path for `docker -v`: Windows path under MSYS/Git-Bash, POSIX elsewhere.
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}

# case name | src dir | source file | flagged helper to query
CASES="
error-injection|benign/watched-helpers/override-return/error-injection/src|error_inject.bpf.c|BpfOverrideReturn
write-user-test|benign/watched-helpers/write-user/write-user-test/src|self_write_test.bpf.c|BpfProbeWriteUser
read-user-trace|benign/watched-helpers/read-user/read-user-trace/src|read_user_trace.bpf.c|BpfProbeReadUserStr
self-watchdog|benign/watched-helpers/send-signal/self-watchdog/src|self_watchdog.bpf.c|BpfSendSignal
proc-metrics|benign/watched-helpers/control/proc-metrics/src|proc_metrics.bpf.c|BpfGetCurrentComm
"

echo "== eBPF helper-based detection demo =="
if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run ./demo.sh" >&2
  exit 1
fi

# Build the detector image if missing (same as detectors/analyze.sh).
if ! docker image inspect ebpfkit-monitor >/dev/null 2>&1; then
  echo ">> building ebpfkit-monitor image..."
  docker build -t ebpfkit-monitor "$root/detectors" >/dev/null
fi

results=""
printf '\n%-18s %-22s %s\n' "CASE" "FLAGGED HELPER" "DETECTOR VERDICT"
printf -- '-%.0s' {1..70}; echo

echo "$CASES" | while IFS='|' read -r name srcdir srcfile helper; do
  [ -z "${name:-}" ] && continue
  abs_src="$root/$srcdir"
  obj="${srcfile%.c}.o"

  # Compile if the object is missing (gitignored; absent on a fresh clone).
  if [ ! -f "$abs_src/$obj" ]; then
    docker run --rm -v "$(hostpath "$abs_src"):/w" -w /w alpine:3.20 \
      sh -c "apk add --no-cache clang llvm >/dev/null 2>&1 && clang -O2 -g -target bpf -c '$srcfile' -o '$obj'" >/dev/null 2>&1
  fi
  if [ ! -f "$abs_src/$obj" ]; then
    printf '%-18s %-22s %s\n' "$name" "$helper" "BUILD FAILED"
    continue
  fi

  # Run the static detector and check whether the flagged helper appears.
  out="$(docker run --rm -v "$(hostpath "$abs_src"):/samples:ro" ebpfkit-monitor \
        report --asset "/samples/$obj" 2>/dev/null)"
  if echo "$out" | grep -q "$helper"; then
    printf '%-18s %-22s %s\n' "$name" "$helper" "FLAGGED (false positive)"
  else
    printf '%-18s %-22s %s\n' "$name" "$helper" "missed"
  fi
done

echo
echo "Baseline (ebpfkit, the real rootkit): CAUGHT via BpfProbeWriteUser + BpfOverrideReturn."
echo "  -> see results/archive/baseline-ebpfkit.md (or run ./reproduce.sh ebpfkit-baseline)"
echo
echo "All benign cases above are legitimate uses of a flagged helper, yet the static"
echo "detector flags them — it keys on the helper, not intent. Per-case detail:"
echo "  benign/CASES.md  and each benign/*/result.md"
