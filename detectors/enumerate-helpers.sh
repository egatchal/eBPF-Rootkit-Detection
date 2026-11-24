#!/usr/bin/env bash
# enumerate-helpers.sh — ground the "only bpf_probe_write_user writes a victim's
# memory" claim in the actual helper set, instead of asserting it.
#
# Docker only; no host installs. feature probe needs the live kernel, so this runs
# --privileged (Docker Desktop shares the WSL2 kernel). Runs from Git-Bash/WSL/Linux.
#
#   ./enumerate-helpers.sh
#
# Prints: (1) how many helpers `bpftool feature probe` reports and whether it lists
# the two dangerous helpers; (2) the authoritative bpf_func_id enum count from the
# kernel uapi header; (3) a classification of every write-capable helper, and the
# single one that writes another process's userspace memory.
set -euo pipefail
export MSYS_NO_PATHCONV=1

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi

docker run --rm --privileged debian:12-slim bash -c '
set -e
apt-get update >/dev/null 2>&1
apt-get install -y --no-install-recommends bpftool linux-libc-dev >/dev/null 2>&1

echo "===== (1) bpftool feature probe (what is AVAILABLE/enabled) ====="
bpftool feature probe > /tmp/fp.txt 2>/dev/null || true
avail=$(grep -oE "\bbpf_[a-z0-9_]+" /tmp/fp.txt | sort -u | wc -l)
echo "  helpers reported available: $avail"
if grep -qiE "probe_write_user|override_return" /tmp/fp.txt; then
  echo "  NOTE: feature probe DOES list the dangerous helpers."
else
  echo "  NOTE: feature probe OMITS bpf_probe_write_user and bpf_override_return"
  echo "        -> it is a filtered view; use the enum below as the authority."
fi
echo

echo "===== (2) authoritative set: bpf_func_id enum (what EXISTS) ====="
hdr=/usr/include/linux/bpf.h
grep -oE "FN\(([a-z0-9_]+)" "$hdr" | sed -E "s/FN\(//" | sort -u > /tmp/enum.txt
echo "  header: $hdr"
echo "  total helpers defined: $(wc -l < /tmp/enum.txt)"
echo

echo "===== (3) write-capable helpers, classified ====="
echo "  -- writes ANOTHER PROCESS user memory --"
grep -iE "write_user|copy_to_user" /tmp/enum.txt | sed "s/^/    bpf_/" || true
echo "  -- writes arbitrary KERNEL memory --"
if grep -qiE "probe_write_kernel|write_kernel" /tmp/enum.txt; then
  grep -iE "probe_write_kernel|write_kernel" /tmp/enum.txt | sed "s/^/    bpf_/"
else
  echo "    (none exist)"
fi
echo "  -- writes packets / maps / delivery channels / dynptr (NOT a victim buffer) --"
grep -iE "store_bytes|csum_replace|csum_update|change_(head|proto|tail|type)|msg_push|seg6_store|store_hdr_opt|map_update|sock_(hash|map)_update|kptr_xchg|_output|seq_write|dynptr_write|sysctl_set_new" /tmp/enum.txt | sed "s/^/    bpf_/" | tr "\n" " "; echo
echo
echo "  => exactly one helper writes a victim process s userspace memory:"
echo "     $(grep -iE "write_user" /tmp/enum.txt | sed "s/^/bpf_/")"
echo
echo "  CAVEAT: this enum covers CLASSIC HELPERS only. kfuncs (BTF-based) are a"
echo "          separate mechanism, not in this list and not matched by the"
echo "          detector helper-ID scan -> the remaining open frontier."
'