#!/usr/bin/env bash
# gen-vmlinux.sh — regenerate isolated-vm/build/vmlinux-local.h, the kernel-type
# snapshot every post-rewrite fixture includes as `#include "vmlinux-local.h"`.
#
# How (all inside Docker, no host toolchain — memory: one-docker-environment):
#   1. Boot the disposable Ubuntu 24.04 guest (isolated-vm/run-vm.sh, QEMU/KVM,
#      -nic user,restrict=on) with a guest script that runs, IN-GUEST,
#        bpftool btf dump file /sys/kernel/btf/vmlinux format c
#      (the stock guest ships a working bpftool — results/live-rootkit-testbed.md §2),
#      compresses the ~3MB header with the best available compressor
#      (zstd -19 | xz -9e | bzip2 -9 | gzip -9), splits the ~600KB archive into
#      32KB chunks, and writes the chunks to /var/tmp/out/. The guest prints
#      `uname -r`, the archive format + sha256, and each chunk's sha256 into the
#      guest log (returned to the host by run-vm.sh).
#
#      Why chunked + merged across boots: the runner returns /var/tmp/out as ONE
#      base64'd tar stream over the serial console (vm-inner.sh), which is slow
#      AND lossy under load — single ~790KB base64 blobs were measured arriving
#      20-46% complete, and tar extracts only the fully-arrived prefix entries.
#      Chunks that survive a boot are verified (per-chunk sha256 against the
#      guest-declared hash) and kept in .gen-chunks/ (gitignored, persists across
#      the retry loop); boots repeat until the whole archive is present, then
#      the merged archive is verified against the guest's whole-archive sha256.
#      The dump is deterministic (same image => same bytes), so chunks from
#      different boots merge cleanly. MAX_TRIES bounds the loop.
#   2. On the host: merge + verify, decompress + guard in a debian container,
#      install.
#
# The snapshot is COMMITTED for reproducibility (it is the fixed contract the
# corpus builds against); re-running this regenerates it from a fresh guest.
#
# Guards (exit non-zero): the dumped header must contain `struct task_struct`
# and `struct cred` — the two types the read/re write fixtures walk.
set -euo pipefail
export MSYS_NO_PATHCONV=1

MAX_TRIES=10

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # isolated-vm/build
isolated="$here/.."                                     # isolated-vm/
state="$here/.gen-chunks"                               # verified chunks; survives failed boots

if ! docker version >/dev/null 2>&1; then
  echo "!! Docker is not running. Start Docker Desktop and re-run." >&2
  exit 1
fi
if ! docker run --rm --device /dev/kvm alpine ls -l /dev/kvm >/dev/null 2>&1; then
  echo "!! /dev/kvm unavailable (KVM check failed); the disposable guest cannot boot." >&2
  exit 1
fi

work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
rm -rf "$state"; mkdir -p "$state" "$work/out"

# --- Step 1: boot the disposable guest; dump + compress + chunk BTF->C in-guest ---
guest="$work/gen-vmlinux-guest.sh"
cat >"$guest" <<'GUEST'
#!/bin/sh
# In-guest (runs as root via run-vm.sh): record the kernel, convert the raw
# kernel BTF to a C header with the guest's own bpftool, compress it as small
# as possible, split into 32KB chunks, and print per-chunk + whole-archive
# sha256s. The chunks land in /var/tmp/out/ and come back (base64 tar over the
# serial console) as <host-out-dir>/out/chunk.*; the sha256 lines land in the
# guest log. Files are chunked so a truncated return keeps its prefix.
set -e
# Keep the serial console quiet while the runner streams our chunks back out
# (late kernel messages interleave into the OUT blob and corrupt it).
echo 3 4 1 3 > /proc/sys/kernel/printk 2>/dev/null || true
echo "kernel: $(uname -r)"
[ -r /sys/kernel/btf/vmlinux ] || { echo "!! /sys/kernel/btf/vmlinux unreadable" >&2; exit 1; }
command -v bpftool >/dev/null 2>&1 \
  || { echo "!! bpftool not available in guest" >&2; exit 1; }
mkdir -p /var/tmp/out
hdr=/var/tmp/out/vmlinux-local.h
bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$hdr"
archive=""; ext=""
for tool in "zstd:-19:zst" "xz:-9e:xz" "bzip2:-9:bz2" "gzip:-9:gz"; do
  c="${tool%%:*}"; rest="${tool#*:}"; lvl="${rest%%:*}"; e="${rest##*:}"
  command -v "$c" >/dev/null 2>&1 || continue
  case "$c" in
    zstd)    zstd -q $lvl -o "$hdr.$e" "$hdr" 2>/dev/null ;;
    xz)      xz $lvl -c "$hdr" > "$hdr.$e" ;;
    bzip2)   bzip2 $lvl -c "$hdr" > "$hdr.$e" ;;
    gzip)    gzip $lvl -c "$hdr" > "$hdr.$e" ;;
  esac
  [ -s "$hdr.$e" ] || { rm -f "$hdr.$e"; continue; }
  archive="$hdr.$e"; ext="$e"; break
done
[ -n "$archive" ] || { echo "!! no compressor available in guest" >&2; exit 1; }
rm -f "$hdr"
echo "archive: vmlinux-local.h.$ext ($(stat -c '%s bytes' "$archive"))"
echo "sha256: $(sha256sum "$archive" | awk '{print $1}')"
# Split into chunks; each chunk's sha256 goes into the guest log so the host
# can verify and keep exactly the chunks that survived the serial return path.
split -b 32768 -d -a 3 "$archive" /var/tmp/out/chunk.
ls /var/tmp/out/chunk.* | sort | while read -r ch; do
  echo "chunk: $(basename "$ch") $(stat -c '%s' "$ch") $(sha256sum "$ch" | awk '{print $1}')"
done
echo "nchunks: $(ls /var/tmp/out/chunk.* | wc -l)"
GUEST

# Retry/merge loop: boot until every chunk is verified present in $state.
# $want (whole-archive sha256), $nchunks and $ext are printed by the guest into
# the TASK section; capture them from whichever attempt delivered them.
want=""; nchunks=""; ext=""
for attempt in $(seq 1 "$MAX_TRIES"); do
  echo ">> boot $attempt/$MAX_TRIES: disposable guest (in-guest bpftool btf dump)..." >&2
  rm -rf "$work/out"; mkdir -p "$work/out"
  set +e
  bash "$isolated/run-vm.sh" "$guest" "$work/out" >"$work/guest-full.log" 2>&1
  rc=$?
  set -e
  [ "$rc" -eq 0 ] || echo "!! run-vm.sh exit $rc (attempt $attempt); merging any progress" >&2

  log="$work/guest-full.log"
  w="$(sed -n 's/^sha256: \([0-9a-f]\{64\}\)$/\1/p' "$log" | tail -1)"
  [ -n "$w" ] && want="$w"
  n="$(sed -n 's/^nchunks: \([0-9][0-9]*\)$/\1/p' "$log" | tail -1)"
  [ -n "$n" ] && nchunks="$n"
  e="$(sed -n 's/^archive: vmlinux-local\.h\.\([a-z0-9]*\) .*$/\1/p' "$log" | tail -1)"
  if [ -n "$e" ]; then
    if [ -z "$ext" ]; then ext="$e"
    elif [ "$ext" != "$e" ]; then
      echo "!! archive format changed between boots ($ext -> $e); cannot merge" >&2
      exit 1
    fi
  fi

  # Keep every returned chunk whose sha256 matches the guest-declared hash.
  kept=0
  sed -n 's/^chunk: \(chunk\.[0-9a-z]*\) [0-9]* \([0-9a-f]\{64\}\)$/\1 \2/p' "$log" >"$work/want.tsv"
  while read -r name hash; do
    [ -n "$name" ] || continue
    f="$work/out/out/$name"
    [ -f "$f" ] || continue
    have="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    [ "$have" = "$hash" ] || continue
    dst="$state/$name"
    if [ ! -f "$dst" ] || [ "$(sha256sum "$dst" 2>/dev/null | awk '{print $1}')" != "$hash" ]; then
      cp "$f" "$dst"; kept=$((kept + 1))
    fi
  done <"$work/want.tsv"
  have_n="$(ls "$state"/chunk.* 2>/dev/null | wc -l)"
  echo ">> attempt $attempt: +$kept new chunk(s); $have_n total in state" >&2
  if [ -n "$nchunks" ] && [ "$have_n" -ge "$nchunks" ]; then
    echo ">> all $nchunks chunk(s) present after $attempt boot(s)" >&2
    break
  fi
done

[ -n "$ext" ]     || { echo "!! no archive line ever captured (all boots failed)" >&2; exit 1; }
[ -n "$want" ]    || { echo "!! whole-archive sha256 never captured" >&2; exit 1; }
[ -n "$nchunks" ] || { echo "!! nchunks line never captured" >&2; exit 1; }
[ "$(ls "$state"/chunk.* 2>/dev/null | wc -l)" -ge "$nchunks" ] \
  || { echo "!! chunk set still incomplete after $MAX_TRIES boots" >&2; exit 1; }

# --- Step 1.5: merge the verified chunks; verify the whole-archive sha256 ---
cat "$state"/chunk.* >"$work/vmlinux-local.h.$ext"
have="$(sha256sum "$work/vmlinux-local.h.$ext" | awk '{print $1}')"
[ "$have" = "$want" ] \
  || { echo "!! merged archive sha256 mismatch: guest $want, merged $have" >&2; exit 1; }
echo ">> merged vmlinux-local.h.$ext sha256 verified" >&2

# --- Step 2: decompress + guards in a container, install on the host ---
# The container script is a plain file (single-quoted heredoc — no host expansion);
# the archive extension crosses via ARC_EXT. The container installs its own
# decompressor (debian:12-slim ships none of zstd/xz/bzip2 by default).
cat >"$work/decompress-guards.sh" <<'CONTAINER'
set -e
arc="/w/vmlinux-local.h.${ARC_EXT:?}"
case "${ARC_EXT}" in
  zst) pkg=zstd ;;
  xz)  pkg=xz-utils ;;
  bz2) pkg=bzip2 ;;
  gz)  pkg=gzip ;;
  *)   echo "!! unknown archive ext: ${ARC_EXT}" >&2; exit 1 ;;
esac
apt-get update -qq >/dev/null 2>&1
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$pkg" >/dev/null 2>&1 \
  || { echo "!! apt-get install $pkg failed" >&2; exit 1; }
case "${ARC_EXT}" in
  zst) zstd -q -d -c "$arc" > /w/vmlinux-local.h ;;
  xz)  xz -d -c "$arc"      > /w/vmlinux-local.h ;;
  bz2) bzip2 -d -c "$arc"   > /w/vmlinux-local.h ;;
  gz)  gzip -d -c "$arc"    > /w/vmlinux-local.h ;;
esac
[ -s /w/vmlinux-local.h ] || { echo '!! empty header' >&2; exit 1; }
# Guards: the two struct types the read/re chains walk must be present.
for g in 'struct task_struct' 'struct cred'; do
  grep -q "$g" /w/vmlinux-local.h || { echo "!! guard failed: header lacks $g" >&2; exit 1; }
done
CONTAINER
echo ">> decompress + guards (debian container)..." >&2
docker run --rm -e ARC_EXT="$ext" -v "$(hostpath "$work"):/w" -w /w debian:12-slim sh /w/decompress-guards.sh

rm -rf "$state"
mv "$work/vmlinux-local.h" "$here/vmlinux-local.h"
echo ">> wrote $here/vmlinux-local.h ($(wc -c < "$here/vmlinux-local.h") bytes)" >&2
echo ">> guards ok: struct task_struct + struct cred present" >&2