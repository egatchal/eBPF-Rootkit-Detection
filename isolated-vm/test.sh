#!/usr/bin/env bash
# Unified front door: run ONE detector against ONE target and print a uniform verdict.
#   ./isolated-vm/test.sh <detector> <target>
#   detector: static-scan | ebpfkit-monitor | bpftool | tracee | loadtime
#   target:   a benign case name (dir under benign/, e.g. write-user-test)  OR  a path to any .o
# static-scan / ebpfkit-monitor run in Docker (no VM). bpftool / tracee / loadtime boot a fresh
# VM each via demo.sh. Final line: "VERDICT <detector> <target>: caught|missed|error ..."
# Exit: 0 = ran to a verdict (caught or missed), 2 = detector could not produce a verdict, 64 = usage.
set -uo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
usage() { echo "usage: $0 <static-scan|ebpfkit-monitor|bpftool|tracee|loadtime> <benign-case|path/to.o>" >&2; exit 64; }
[ $# -eq 2 ] || usage
det="$1"; target="$2"
case "$det" in static-scan|ebpfkit-monitor|bpftool|tracee|loadtime) ;; *) echo "!! unknown detector: $det" >&2; usage ;; esac

hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;; *) (cd "$1" && pwd) ;; esac; }

# ---- resolve target -> absolute object path --------------------------------
obj=""
if [ -f "$target" ]; then
  obj="$(cd "$(dirname "$target")" && pwd)/$(basename "$target")"
else
  d="$(find "$root/benign" -type d -name "$target" -print 2>/dev/null | head -n1)/src"
  if [ -d "$d" ]; then
    obj="$(ls "$d"/*.bpf.o 2>/dev/null | head -n1 || true)"
    if [ -z "$obj" ]; then
      c="$(ls "$d"/*.bpf.c 2>/dev/null | head -n1 || true)"
      [ -n "$c" ] || { echo "!! benign case '$target' has no .bpf.o or .bpf.c in $d" >&2; exit 64; }
      echo ">> building $(basename "$c") in Docker (clang -target bpf)..." >&2
      docker run --rm -v "$(hostpath "$d"):/w" -w /w alpine:3.20 \
        sh -c "apk add --no-cache clang llvm >/dev/null 2>&1 && clang -O2 -g -target bpf -c '$(basename "$c")' -o '$(basename "${c%.c}.o")'" >&2 \
        || { echo "!! build failed for $c" >&2; exit 2; }
      obj="${c%.c}.o"
    fi
  else
    echo "!! target '$target' is neither an existing file nor a benign case (looked for $d)" >&2
    echo "   benign cases: $(find "$root/benign" -type d -name src | sed 's#/src$##' | xargs -n1 basename | sort | tr '\n' ' ')" >&2
    exit 64
  fi
fi
[ -f "$obj" ] || { echo "!! object not found: $obj" >&2; exit 64; }
echo ">> detector=$det object=$obj"

# Watched helpers. static-scan uses an EXPANDED set plus attach-point rules, defined in
# detectors/static-helper-scan/scan.sh (sibling read/signal/path primitives + generic-read-
# in-uprobe + kernel-read-in-return-probe). The regex below is the narrower core set that the
# HELPER-line-parsing detectors (bpftool/loadtime) match; keep it in sync if those are rebuilt.
FLAGGED_RE='bpf_probe_write_user|bpf_override_return|bpf_send_signal|bpf_probe_read_user'
verdict="error"; detail=""; where=""; rc=0

case "$det" in
  static-scan)
    out="$("$root/detectors/static-helper-scan/demo.sh" "$obj" 2>&1)"; r=$?
    echo "$out"; where="output above (scanner: detectors/static-helper-scan/)"
    case $r in 0) verdict=missed ;; 1) verdict=caught; detail="flagged helper" ;; *) verdict=error; detail="scanner exit $r" ;; esac ;;
  ebpfkit-monitor)
    if ! docker image inspect ebpfkit-monitor >/dev/null 2>&1; then
      echo ">> building ebpfkit-monitor image..." >&2
      docker build -t ebpfkit-monitor "$root/detectors" >&2 || true
    fi
    out="$(docker run --rm -v "$(hostpath "$(dirname "$obj")"):/samples:ro" ebpfkit-monitor report --asset "/samples/$(basename "$obj")" 2>&1)"; r=$?
    echo "$out"; where="output above (detectors/ebpfkit-monitor report)"
    if [ $r -ne 0 ]; then verdict=error; detail="ebpfkit-monitor exit $r"
    elif echo "$out" | grep -qE 'BpfProbeWriteUser|BpfOverrideReturn'; then verdict=caught; detail="flagged helper in report"
    else verdict=missed; fi ;;
  bpftool|tracee|loadtime)
    "$here/demo.sh" "--$det" --obj "$obj"; r=$?
    vf="$here/.cache/$det-out/out/$det-verdict.txt"; where="$vf"
    if [ $r -ne 0 ] || [ ! -f "$vf" ]; then
      verdict=error; detail="VM run failed (exit $r; e.g. object failed to load in guest kernel)"
    else
      case "$det" in
        bpftool)  if grep -qE "^HELPER ($FLAGGED_RE): visible" "$vf"; then verdict=caught; detail="flagged helper visible in xlated dump"; else verdict=missed; fi
                  grep -q '^ENUMERABLE: no' "$vf" && detail="$detail; program NOT enumerable by prog show" ;;
        tracee)   if grep -q '^SIGNATURE_TRIPPED: yes' "$vf"; then verdict=caught; detail="signature tripped"
                  elif grep -q '^SIGNATURE_TRIPPED: no' "$vf"; then verdict=missed; detail="no signature (security_bpf events only)"; fi ;;
        loadtime) if grep -qE "^HELPER ($FLAGGED_RE): seen" "$vf"; then verdict=caught; detail="flagged helper id seen at BPF_PROG_LOAD"
                  elif grep -q '^LOAD_OBSERVED: yes' "$vf"; then verdict=missed; fi ;;
      esac
    fi ;;
esac

[ "$verdict" = error ] && rc=2
echo
echo "VERDICT $det $target: $verdict${detail:+ ($detail)}"
echo "DETAIL  $where"
exit $rc
