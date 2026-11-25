#!/usr/bin/env bash
# run-detectors.sh: benign-suite x detector matrix, driven by isolated-vm/test.sh.
#   ./run-detectors.sh        static-scan + ebpfkit-monitor x 5 benign cases (Docker, no VM, fast)
#   ./run-detectors.sh --vm   also bpftool / tracee / loadtime (a fresh VM boot per run; slow)
# (The old WSL2 privileged-container bpftool/Tracee demos were retired; see isolated-vm/README.md.)
set -uo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dets="static-scan ebpfkit-monitor"
[ "${1:-}" = "--vm" ] && dets="$dets bpftool tracee loadtime"
cases="error-injection write-user-test read-user-trace self-watchdog proc-metrics"
docker version >/dev/null 2>&1 || { echo "!! Docker is not running." >&2; exit 1; }
for c in $cases; do
  for d in $dets; do
    "$root/isolated-vm/test.sh" "$d" "$c" 2>&1 | grep '^VERDICT' || echo "VERDICT $d $c: error (no verdict)"
  done
done
echo
echo "Legend: caught on a benign case = false positive (keys on the helper, not intent)."
echo "Full write-up: benign/CASES.md; retired-demo results: isolated-vm/README.md."
