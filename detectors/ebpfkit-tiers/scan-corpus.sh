#!/usr/bin/env bash
# scan-corpus.sh -- re-measure the static ebpfkit watchlist verdicts for the corpus and
# (re)write results/ebpfkit-tiers-persample.tsv.
#
# WHAT THIS REPRODUCES
#   The static axis only: what ebpfkit-monitor's four widening watchlists (base/V1/V2/V3)
#   flag for each attack object. It runs detectors/ebpfkit-tiers/tiers.sh (one parser, four
#   watchlists) over every variants/**/*.bpf.o and rewrites the base/v1/v2/v3 columns.
#
# WHAT IT CARRIES OVER (not derivable from a static scan)
#   group, sample, loadable. The `loadable` column is the 6.8 kernel verifier result, a VM
#   fact, so it is preserved unchanged from the existing TSV. The benign/* and mal rows are
#   preserved too: benign false positives are measured by `reproduce.sh benign-matrix`, and
#   the mal rows are the gated real-rootkit scan (`reproduce.sh ebpfkit-baseline` /
#   `rootkit-baselines`). build-attack-labels.py consumes only the variants rows, which this
#   script regenerates in full.
#
# A variants object missing on disk keeps its recorded verdict and is listed on stderr.
#
#   scan-corpus.sh [--out <path>] [--only <name>[,<name>...]]
#     --out    output TSV (default: results/ebpfkit-tiers-persample.tsv)
#     --only   re-measure just these variants samples (others preserved); for verification
set -uo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # detectors/ebpfkit-tiers
ctx="$(cd "$here/.." && pwd)"                          # detectors/  (image build context)
root="$(cd "$here/../.." && pwd)"                      # repo root
hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W);; *) (cd "$1" && pwd);; esac; }

out="$root/results/ebpfkit-tiers-persample.tsv"
only=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out)  [ $# -ge 2 ] || { echo "!! --out needs a path" >&2; exit 64; }; out="$2"; shift 2 ;;
    --only) [ $# -ge 2 ] || { echo "!! --only needs a list" >&2; exit 64; }; only="$2"; shift 2 ;;
    *) echo "!! unknown arg: $1" >&2; exit 64 ;;
  esac
done

[ -f "$out" ] || { echo "!! existing TSV not found at $out (needed for the group/loadable skeleton)" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || { echo "!! docker not found on PATH" >&2; exit 1; }
docker version >/dev/null 2>&1 || { echo "!! Docker is not running. Start Docker Desktop and retry." >&2; exit 1; }

# 1. Ensure the variants objects exist (they are gitignored; a fresh clone has none).
if [ -z "$(find "$root/variants" -name '*.bpf.o' 2>/dev/null | head -n1)" ]; then
  echo ">> no variants objects on disk; building them (isolated-vm/build/build-all.sh)..." >&2
  "$root/isolated-vm/build/build-all.sh" || echo "!! build-all reported failures; continuing with what built" >&2
fi

# 2. Ensure the ebpfkit-tiers image (same parser as the ebpfkit-monitor column).
if ! docker image inspect ebpfkit-tiers >/dev/null 2>&1; then
  echo ">> building ebpfkit-tiers image..." >&2
  docker build -t ebpfkit-tiers -f "$here/Dockerfile" "$(hostpath "$ctx")" >/dev/null
fi

# 3. Re-measure every variants object inside one container (fast; no per-object docker run).
echo ">> scanning variants objects at base/V1/V2/V3..." >&2
meas="$(mktemp)"; trap 'rm -f "$meas"' EXIT
ONLY="$only" docker run --rm --entrypoint sh \
  -e ONLY="$only" \
  -v "$(hostpath "$root"):/w:ro" ebpfkit-tiers -c '
    set -u
    for o in $(find /w/variants -name "*.bpf.o" | sort); do
      s=$(basename "$o" .bpf.o)
      if [ -n "${ONLY:-}" ]; then case ",$ONLY," in *",$s,"*) ;; *) continue ;; esac; fi
      line=$(ebpfkit-tiers "$o" 2>/dev/null | grep "^TIERS" || true)
      b=$(printf "%s" "$line"  | sed -n "s/.*base=\([01]\).*/\1/p")
      v1=$(printf "%s" "$line" | sed -n "s/.*v1=\([01]\).*/\1/p")
      v2=$(printf "%s" "$line" | sed -n "s/.*v2=\([01]\).*/\1/p")
      v3=$(printf "%s" "$line" | sed -n "s/.*v3=\([01]\).*/\1/p")
      if [ -z "$b" ]; then echo "SKIP $s (no TIERS trailer)" >&2; continue; fi
      printf "MEAS\t%s\t%s\t%s\t%s\t%s\n" "$s" "$b" "$v1" "$v2" "$v3"
    done
  ' > "$meas"

nmeas=$(grep -c '^MEAS' "$meas" || true)
echo ">> re-measured $nmeas variants objects" >&2

# 4. Merge: rewrite base/v1/v2/v3 for measured variants rows; preserve everything else.
tmp="$(mktemp)"
awk -F'\t' -v OFS='\t' '
  FNR==NR { if ($1=="MEAS") { m[$2]=1; b[$2]=$3; v1[$2]=$4; v2[$2]=$5; v3[$2]=$6 } next }
  /^#/ || /^group\t/ || $0=="" { print; next }
  $1=="variants" && ($2 in m) { $4=b[$2]; $5=v1[$2]; $6=v2[$2]; $7=v3[$2]; print; seen[$2]=1; next }
  { print }
  END {
    # variants rows in the TSV that we did NOT re-measure (object missing / filtered out)
    for (s in m) {}  # no-op; preserved set computed on host below
  }
' "$meas" "$out" > "$tmp"

mv "$tmp" "$out"

# 5. Report preserved variants rows (recorded but not re-measured this run).
echo ">> wrote $out" >&2
if [ -z "$only" ]; then
  missing="$(awk -F'\t' 'FNR==NR{if($1=="MEAS")m[$2]=1;next} $1=="variants"{ if(!($2 in m)) print "   preserved (no object on disk): "$2 }' "$meas" "$out")"
  [ -n "$missing" ] && { echo ">> variants rows kept at recorded verdict:" >&2; printf '%s\n' "$missing" >&2; }
fi
echo ">> benign/* and mal rows preserved (measured via benign-matrix / ebpfkit-baseline)." >&2
