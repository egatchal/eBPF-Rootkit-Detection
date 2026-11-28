#!/usr/bin/env bash
# Suite runner: detectors x (benign cases + operator-supplied malicious objects), grouped summary.
#   ./isolated-vm/test-suite.sh [--detector <name>] [--vm] [--mal <path.o>]...
#   default detectors: static-scan ebpfkit-monitor (Docker, fast, no VM)
#   --detector <n>   run only that detector (static-scan|ebpfkit-monitor|bpftool|tracee|loadtime)
#   --vm             add bpftool tracee loadtime (a VM boot per run; slow). Ignored with --detector.
#   --mal <path>     malicious object by path (repeatable). The genuine rootkit is operator-run/gated.
# Benign targets = every case dir under benign/. Malicious targets = --mal paths PLUS everything dropped in
# mal/<name>/ (EVERY prebuilt *.bpf.o is a target; else each *.bpf.c is compiled in Docker, a failed compile = error).
# A multi-program sample (e.g. a rootkit repo's many *.bpf.o) yields one verdict per program, labeled <name>/<program>.
# Per pair it calls test.sh and parses its VERDICT line.
# Benign "caught" = FALSE POSITIVE; malicious "caught" = DETECTION; "error" is counted separately.
set -uo pipefail
export MSYS_NO_PATHCONV=1
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
usage() { echo "usage: $0 [--detector <name>] [--vm] [--mal <path.o>]..." >&2; exit 64; }

det_one=""; vm=0; mals=()
while [ $# -gt 0 ]; do
  case "$1" in
    --detector) [ $# -ge 2 ] || usage; det_one="$2"; shift 2 ;;
    --vm) vm=1; shift ;;
    --mal) [ $# -ge 2 ] || usage; mals+=("$2"); shift 2 ;;
    *) usage ;;
  esac
done
if [ -n "$det_one" ]; then dets=("$det_one")
else dets=(static-scan ebpfkit-monitor); [ $vm -eq 1 ] && dets+=(bpftool tracee loadtime); fi
for m in ${mals[@]+"${mals[@]}"}; do [ -f "$m" ] || { echo "!! --mal object not found: $m" >&2; exit 64; }; done
docker version >/dev/null 2>&1 || { echo "!! Docker is not running." >&2; exit 1; }

benign=()
while IFS= read -r s; do benign+=("$(basename "$(dirname "$s")")"); done < <(find "$root/benign" -type d -name src | sort)

hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;; *) (cd "$1" && pwd) ;; esac; }

# Malicious targets: parallel arrays mal_t (object path, or "" if it could not be built) and mal_l (label).
mal_t=(); mal_l=(); mal_seen="|"
add_mal() {  # path label
  local k="$1"; [ -n "$1" ] && k="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
  case "$mal_seen" in *"|$k|"*) return ;; esac
  mal_seen="$mal_seen$k|"; mal_t+=("$1"); mal_l+=("$2")
}
resolve_mal_dir() {  # dir label -> add EVERY *.bpf.o (per-program); else compile each *.bpf.c
  local d="$1" l="$2" o c stem multi=0 objs=() srcs=()
  while IFS= read -r o; do [ -n "$o" ] && objs+=("$o"); done < <(ls "$d"/*.bpf.o 2>/dev/null || true)
  # label is "<name>/<program>" when a dir holds several programs, else just "<name>"
  sublabel() { if [ "$multi" -eq 1 ]; then echo "$l/$(basename "$1" .bpf.o)"; else echo "$l"; fi; }
  if [ "${#objs[@]}" -gt 0 ]; then
    [ "${#objs[@]}" -gt 1 ] && multi=1
    for o in "${objs[@]}"; do add_mal "$o" "$(sublabel "$o")"; done
    return 0
  fi
  while IFS= read -r c; do [ -n "$c" ] && srcs+=("$c"); done < <(ls "$d"/*.bpf.c 2>/dev/null || true)
  [ "${#srcs[@]}" -gt 0 ] || return 0
  [ "${#srcs[@]}" -gt 1 ] && multi=1
  for c in "${srcs[@]}"; do
    stem="$(basename "$c" .bpf.c)"
    echo ">> building $l/$stem.bpf.c in Docker (clang -target bpf)..." >&2
    if docker run --rm -v "$(hostpath "$d"):/w" -w /w alpine:3.20         sh -c "apk add --no-cache clang llvm >/dev/null 2>&1 && clang -O2 -g -target bpf -c '$(basename "$c")' -o '$(basename "${c%.c}.o")'" >&2; then
      add_mal "${c%.c}.o" "$(sublabel "${c%.c}.o")"
    else
      echo "!! build failed for $c (recorded as error)" >&2; add_mal "" "$(sublabel "${c%.c}.o")"
    fi
  done
}
for m in ${mals[@]+"${mals[@]}"}; do add_mal "$m" "$(basename "$m")"; done
for d in "$root"/mal/*/; do [ -d "$d" ] && resolve_mal_dir "${d%/}" "$(basename "$d")"; done
resolve_mal_dir "$root/mal" "mal"   # sample dropped directly under mal/

results=()   # "class|det|label|verdict"
run_one() {  # class det target label
  local out v
  out="$("$here/test.sh" "$2" "$3" 2>&1)"
  v="$(printf '%s\n' "$out" | grep '^VERDICT ' | tail -n1 | sed -E 's/^VERDICT [^ ]+ .*: ([a-z]+).*/\1/')"
  case "$v" in caught|missed|error) ;; *) v=error ;; esac
  results+=("$1|$2|$4|$v")
  echo ">> $1 $2 $4: $v" >&2
}
for d in "${dets[@]}"; do
  for b in "${benign[@]}"; do run_one BENIGN "$d" "$b" "$b"; done
  for ((i=0; i<${#mal_t[@]}; i++)); do
    if [ -n "${mal_t[$i]}" ]; then run_one MALICIOUS "$d" "${mal_t[$i]}" "${mal_l[$i]}"
    else results+=("MALICIOUS|$d|${mal_l[$i]}|error"); echo ">> MALICIOUS $d ${mal_l[$i]}: error (build failed)" >&2; fi
  done
done

echo; echo "================ TEST SUITE SUMMARY ================"
section() {  # class header
  echo "== $2 =="
  local n=0 r c d l v
  for r in "${results[@]}"; do
    IFS='|' read -r c d l v <<<"$r"
    [ "$c" = "$1" ] || continue
    printf '  %-16s %-22s %s\n' "$d" "$l" "$v"; n=$((n+1))
  done
  if [ $n -eq 0 ]; then echo "  (none) malicious objects: drop in mal/<name>/ or pass --mal <path.o>; the genuine rootkit is operator-run/gated."; fi
}
section BENIGN "BENIGN (caught here = FALSE POSITIVE)"
section MALICIOUS "MALICIOUS (caught here = DETECTION)"
echo "== TOTALS (per detector; errors excluded from caught/missed) =="
for d in "${dets[@]}"; do
  bc=0; bn=0; be=0; mc=0; mn=0; me=0
  for r in "${results[@]}"; do
    IFS='|' read -r c dd l v <<<"$r"; [ "$dd" = "$d" ] || continue
    if [ "$c" = BENIGN ]; then
      case $v in caught) bc=$((bc+1)); bn=$((bn+1)) ;; missed) bn=$((bn+1)) ;; *) be=$((be+1)) ;; esac
    else
      case $v in caught) mc=$((mc+1)); mn=$((mn+1)) ;; missed) mn=$((mn+1)) ;; *) me=$((me+1)) ;; esac
    fi
  done
  printf '  %-16s benign caught %d/%d (false positives, %d error)  |  mal caught %d/%d (detections, %d error)\n' "$d:" $bc $bn $be $mc $mn $me
done
