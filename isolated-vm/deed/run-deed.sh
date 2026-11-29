#!/usr/bin/env bash
# run-deed.sh — generic deed-boot runner (loadable corpus, Tasks 4-10).
#
# Usage (from the repo root or anywhere; paths repo-relative or absolute):
#   [KERNEL_CMDLINE="lsm=apparmor,integrity,bpf"] ./isolated-vm/deed/run-deed.sh \
#       isolated-vm/deed/manifests/<family>/<fixture>.manifest.json [more manifests...]
#
# ONE disposable boot runs every listed manifest SEQUENTIALLY via the deed-driver
# (each driver process loads, attaches, triggers, verifies, then detaches on exit —
# hooks never co-exist across manifests; still only batch fixtures whose attach hooks
# differ, per the plan's batching constraint). Exit 0 = every manifest verified;
# otherwise the first failing driver code (4 = DEED_FAILED, 2 = DEED_DRIVER_ERROR,
# 3 = kernel-config axis assert failed).
#
# Manifest conventions this runner establishes (family tasks follow these):
#   - objects[].path: "<fixture>.bpf.o" — a BASENAME (no directories). The driver
#     resolves it against the manifest's own directory; the runner finds the source
#     as the unique variants/**/<fixture>.bpf.c, builds it in Docker with the corpus
#     compile contract, and stages the object beside the manifest's staged copy.
#   - trigger/verify cmds run through /bin/sh -c as root in-guest, cwd = the manifest's
#     staged directory; reference family trigger scripts by their in-guest absolute
#     path /root/deed/triggers/<name>.sh; use the manifest env map for canary values.
#
# Staging note: WITH_DEED=1 stages the image's /opt/deed as `deed/` on the data ISO,
# so the repo overlay rides as `deed-extra/` (vm-inner.sh would nest a DATA_DIR
# `deed/` into `deed/deed/`). The in-guest runner (guest/deed-run.sh) overlays
# deed-extra onto /root/deed before running the driver.
#
# Output: .cache/deed-run/out/deed-<name>-verdict.txt per manifest (+ guest.log);
# a summary block per manifest is printed here (verdict lines, not full dumps).
set -euo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"        # isolated-vm/
root="$(cd "$here/.." && pwd)"                                # repo root (worktree root)
hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
die() { echo "!! $*" >&2; exit 1; }
[ $# -ge 1 ] || { echo "usage: $0 <manifest.json> [<manifest.json> ...]" >&2; exit 64; }
docker version >/dev/null 2>&1 || die "Docker is not running. Start Docker Desktop and re-run."
docker run --rm --device /dev/kvm alpine ls -l /dev/kvm >/dev/null 2>&1 \
  || die "/dev/kvm unavailable (KVM check failed); the disposable guest cannot boot."
if ! docker image inspect isolated-vm >/dev/null 2>&1; then
  echo ">> building isolated-vm image..." >&2
  docker build -t isolated-vm "$(hostpath "$here")"
fi

# --- 1. resolve manifests; enforce the manifests/ tree; collect object sources ---
guest_manifests=()   # paths relative to /root/deed (what deed-manifests lists)
srcs=()               # repo-relative sources (posix)
for m in "$@"; do
  if [ -f "$m" ]; then abs="$m"; else abs="$root/$m"; fi
  [ -f "$abs" ] || die "no such manifest: $m"
  abs="${abs//\\///}"
  rel="${abs#"$root"/}"
  case "$rel" in
    isolated-vm/deed/manifests/*) ;;
    *) die "manifest not under isolated-vm/deed/manifests/ (got: $rel)" ;;
  esac
  sub="${rel#isolated-vm/deed/manifests/}"
  guest_manifests+=("manifests/$sub")
  # objects: basename paths only (this runner's convention).
  # (strip a trailing CR: python on Windows writes \r\n line endings to the pipe)
  while IFS= read -r obj; do
    obj="${obj%$'\r'}"
    [ -n "$obj" ] || continue
    case "$obj" in
      */*) die "manifest $rel uses a non-basename objects[].path ($obj) — use <fixture>.bpf.o beside the manifest" ;;
    esac
    name="${obj%.bpf.o}"
    [ "$name" != "$obj" ] || die "manifest $rel object '$obj' is not a .bpf.o"
    # hostpath form: MSYS_NO_PATHCONV=1 keeps $root in POSIX /c/... form, which the
    # native Git-Bash find also rejects; use the Windows form + sed it back.
    hit=$(find "$(hostpath "$root")/variants" -name "$name.bpf.c" | sed "s|^$(hostpath "$root")/||")
    [ "$(printf '%s\n' "$hit" | grep -c .)" -eq 1 ] \
      || die "fixture source for '$obj' not unique in variants/ (got: ${hit:-none})"
    srcs+=("$hit")
  done < <(python - "$abs" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
for o in m["objects"]:
    print(o["path"])
PY
)
done
# unique sources, keep order
mapfile -t srcs < <(printf '%s\n' "${srcs[@]}" | awk '!seen[$0]++')

# --- 2. build the objects in Docker (corpus compile contract, one container) ---
echo ">> building ${#srcs[@]} object(s) in Docker..." >&2
docker run --rm -v "$(hostpath "$root"):/w" -w /w debian:12-slim sh -c '
  set -u
  apt-get update -qq >/dev/null 2>&1 || { echo "!! apt-get update failed" >&2; exit 1; }
  apt-get install -y -qq --no-install-recommends clang llvm libbpf-dev >/dev/null 2>&1 \
    || { echo "!! apt-get install clang llvm libbpf-dev failed" >&2; exit 1; }
  fail=0
  for src in "$@"; do
    o="${src%.c}.o"
    if clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/w/isolated-vm/build \
              -c "$src" -o "$o" 2>/tmp/clang.err \
       || clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -I/w/isolated-vm/build \
              -I/usr/include/x86_64-linux-gnu -c "$src" -o "$o" 2>>/tmp/clang.err; then
      echo "BUILD ok $src"
    else
      echo "BUILD fail $src" >&2; sed "s|^|    |" /tmp/clang.err >&2; fail=1
    fi
  done
  exit $fail' sh "${srcs[@]}"

# --- 3. stage the data ISO contents: deed-extra (manifests + objects + triggers) ---
stage="$here/.cache/deed-run.$$"   # $$-unique: parallel family runs never collide
data="$stage/data"; out="$stage/out"
rm -rf "$stage"; mkdir -p "$data/deed-extra/manifests" "$out"
# manifests, then their objects beside them ("<obj>\t<staged family dir>" listing)
while IFS= read -r gm; do
  abs="$root/isolated-vm/deed/$gm"   # gm = manifests/<family>/<name>.manifest.json
  d="$data/deed-extra/$(dirname "$gm")"
  mkdir -p "$d"
  cp "$abs" "$d/"
done < <(printf '%s\n' "${guest_manifests[@]}")
while IFS=$'\t' read -r obj family; do
  obj="${obj%$'\r'}"                           # (python \r\n on Windows pipes)
  family="${family%$'\r'}"                     # (same CRLF: strip before use as a path)
  [ -n "$obj" ] || continue
  name="${obj%.bpf.o}"
  src=$(find "$(hostpath "$root")/variants" -name "$name.bpf.c" | head -1)
  o="${src%.c}.o"
  [ -f "$o" ] || die "built object missing: $o (built under $(hostpath "$root") — check step 2 output)"
  cp "$o" "$data/deed-extra/$family/"
done < <(python - "$(hostpath "$root")" "${guest_manifests[@]}" <<'PY'
import json, os, sys
root = sys.argv[1]
for gm in sys.argv[2:]:
    m = json.load(open(os.path.join(root, "isolated-vm", "deed", gm), encoding="utf-8"))
    for o in m["objects"]:
        print("%s\t%s" % (o["path"], os.path.dirname(gm)))
PY
)
if [ -d "$here/deed/triggers" ]; then
  mkdir -p "$data/deed-extra/triggers"
  cp -r "$here/deed/triggers/." "$data/deed-extra/triggers/"
  chmod +x "$data/deed-extra/triggers/"*.sh 2>/dev/null || true
fi
printf '%s\n' "${guest_manifests[@]}" > "$data/deed-manifests"
[ -n "${KERNEL_CMDLINE:-}" ] && printf '%s' "$KERNEL_CMDLINE" > "$data/expected-cmdline"

# --- 4. boot; report per-manifest verdicts; propagate the guest rc ---
echo ">> deed boot: ${#guest_manifests[@]} manifest(s)${KERNEL_CMDLINE:+ (KERNEL_CMDLINE=$KERNEL_CMDLINE)}..." >&2
rc=0
KERNEL_CMDLINE="${KERNEL_CMDLINE:-}" DATA_DIR="$data" WITH_DEED=1 \
  "$here/run-vm.sh" "$here/guest/deed-run.sh" "$out" || rc=$?
fail=0
for gm in "${guest_manifests[@]}"; do
  name=$(basename "$gm" .manifest.json)
  v="$out/out/deed-$name-verdict.txt"
  echo "---- $name ----"
  if [ -s "$v" ]; then
    grep -E '^(MANIFEST|AXIS_CMDLINE|DRIVER_EXIT|DEED_VERIFIED|DEED_FAILED|DEED_DRIVER_ERROR):' "$v" || cat "$v"
  else
    echo "!! no verdict returned for $name (see $out/guest.log)"
    fail=1
  fi
done
[ "$rc" -eq 0 ] || echo "!! deed run exit $rc (verdicts above; full output: $out/out/)" >&2
[ "$fail" -eq 0 ] || exit 1
exit "$rc"