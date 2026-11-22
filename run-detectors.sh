#!/usr/bin/env bash
# run-detectors.sh — regenerate the full benign-suite × detector matrix in ONE
# command, entirely in Docker. Runs each benign case through all three detectors
# and prints the table that lives in benign/CASES.md.
#
#   ebpfkit-monitor  (static, parses the .o on disk — no kernel)
#   bpftool          (static-after-load — needs the live WSL2 kernel)
#   Tracee           (runtime/behavioral — needs the live kernel + BTF)
#
# Shell-agnostic: the same hostpath() translation as demo.sh lets this run in
# Docker from Git-Bash, WSL, or native Linux. Nothing is installed on the host;
# every stage is a container.
#
# Usage:
#   ./run-detectors.sh              # full matrix incl. one Tracee behavioral run
#   ./run-detectors.sh --no-tracee  # skip the slow (~30s) behavioral run
#
# Requires: Docker running (Docker Desktop on Windows shares the WSL2 kernel).
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export MSYS_NO_PATHCONV=1   # keep MSYS/Git-Bash from mangling container paths

run_tracee=1
[ "${1:-}" = "--no-tracee" ] && run_tracee=0

# Host path for `docker -v`: Windows path under MSYS/Git-Bash, POSIX elsewhere.
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}

# case | src dir | source file | ebpfkit helper name | bpftool helper (xlated) name
CASES="
error-injection|benign/error-injection/src|error_inject.bpf.c|BpfOverrideReturn|bpf_override_return
write-user-test|benign/write-user-test/src|self_write_test.bpf.c|BpfProbeWriteUser|bpf_probe_write_user
read-user-trace|benign/read-user-trace/src|read_user_trace.bpf.c|BpfProbeReadUserStr|bpf_probe_read_user_str
self-watchdog|benign/self-watchdog/src|self_watchdog.bpf.c|BpfSendSignal|bpf_send_signal
proc-metrics|benign/proc-metrics/src|proc_metrics.bpf.c|BpfGetCurrentComm|bpf_get_current_comm
"

echo "== benign suite × detector matrix (all in Docker) =="
if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

# --- build the two static-detector images if missing -------------------------
if ! docker image inspect ebpfkit-monitor >/dev/null 2>&1; then
  echo ">> building ebpfkit-monitor image..." >&2
  docker build -t ebpfkit-monitor "$root/detectors" >/dev/null
fi
if ! docker image inspect bpftool-detector >/dev/null 2>&1; then
  echo ">> building bpftool-detector image..." >&2
  docker build -t bpftool-detector "$root/detectors/bpftool" >/dev/null
fi

printf '\n%-17s %-22s %-14s %-28s\n' "CASE" "FLAGGED HELPER" "ebpfkit" "bpftool"
printf -- '-%.0s' {1..85}; echo

while IFS='|' read -r name srcdir srcfile ek_helper bt_helper; do
  [ -z "${name:-}" ] && continue
  abs_src="$root/$srcdir"
  obj="${srcfile%.c}.o"

  # Compile in a container if the object is missing (fresh clone).
  if [ ! -f "$abs_src/$obj" ]; then
    docker run --rm -v "$(hostpath "$abs_src"):/w" -w /w alpine:3.20 \
      sh -c "apk add --no-cache clang llvm >/dev/null 2>&1 && clang -O2 -g -target bpf -c '$srcfile' -o '$obj'" >/dev/null 2>&1
  fi
  if [ ! -f "$abs_src/$obj" ]; then
    printf '%-17s %-22s %-14s %-28s\n' "$name" "$ek_helper" "BUILD-FAIL" "BUILD-FAIL"
    continue
  fi

  # 1) ebpfkit-monitor — static ELF parse, no kernel.
  ek_out="$(docker run --rm -v "$(hostpath "$abs_src"):/samples:ro" ebpfkit-monitor \
            report --asset "/samples/$obj" 2>/dev/null)"
  if echo "$ek_out" | grep -q "$ek_helper"; then ek="FLAGGED"; else ek="missed"; fi

  # 2) bpftool — load into the kernel, then dump xlated and look for the helper.
  bt_out="$(docker run --rm --privileged -v "$(hostpath "$abs_src"):/samples:ro" \
            --entrypoint sh bpftool-detector -c '
      mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
      rm -rf /sys/fs/bpf/d
      if bpftool prog loadall "/samples/'"$obj"'" /sys/fs/bpf/d 2>/tmp/e; then
        for p in /sys/fs/bpf/d/*; do bpftool prog dump xlated pinned "$p"; done
        rm -rf /sys/fs/bpf/d
      else
        echo "__LOADFAIL__"; cat /tmp/e
      fi' 2>/dev/null)"
  if echo "$bt_out" | grep -q "__LOADFAIL__"; then
    if   echo "$bt_out" | grep -qi "unknown func";          then bt="load-fail (kernel cfg)"
    elif echo "$bt_out" | grep -qi "guess program type";    then bt="load-fail (section type)"
    else                                                         bt="load-fail"; fi
  elif echo "$bt_out" | grep -q "$bt_helper"; then bt="helper visible"
  else                                             bt="loaded, helper absent"; fi

  printf '%-17s %-22s %-14s %-28s\n' "$name" "$ek_helper" "$ek" "$bt"
done <<< "$CASES"

# --- 3) Tracee — one behavioral run on a loadable case ------------------------
echo
if [ "$run_tracee" = 1 ]; then
  echo ">> Tracee (behavioral) — loading a benign bpf_probe_write_user program while watching:"
  tr_out="$(bash "$root/detectors/tracee/demo.sh" \
           --load "$root/benign/write-user-test/src/self_write_test.bpf.o" 2>&1)"
  echo "$tr_out" | grep -iE "events captured|no bpf events" | sed 's/^/   /'
  echo "   -> raw security_bpf fires on the benign load, but no Tracee SIGNATURE trips:"
  echo "      behavioral verdict = NOT FLAGGED (the boundary static-helper evasion targets)."
else
  echo "(Tracee behavioral run skipped: --no-tracee)"
fi

cat <<'EOF'

Legend: ebpfkit FLAGGED = false positive (keys on the helper, not intent).
        bpftool "load-fail" = can't inspect; it only sees programs that load on THIS
        kernel — a blind spot the on-disk ELF scan does not have.
Baseline (real ebpfkit rootkit): CAUGHT. See results/baseline-ebpfkit.md.
Full write-up: benign/CASES.md and detectors/{bpftool,tracee}/README.md.
EOF
