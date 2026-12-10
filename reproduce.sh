#!/usr/bin/env bash
# reproduce.sh -- one front door to regenerate the paper's results.
#
# Everything runs in Docker (no host Python, no host toolchain). Works from
# Git-Bash, WSL, or Linux. The VM measurement additionally needs KVM.
#
#   ./reproduce.sh <target> [args]
#   ./reproduce.sh help          # list targets
#
# The pipeline has three layers, all reachable here:
#   measurement  (detectors over the corpus)  -> results/*.tsv       [slow; --vm needs KVM]
#   table        (join + validate)            -> results/attack-labels.csv
#   figures      (render)                     -> figures/out/*
# The fast targets rebuild the table and figures from the measurement TSVs already
# committed in results/. Re-measuring from scratch is opt-in (measure / --vm / baselines).
set -uo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
hostpath() { case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W);; *) (cd "$1" && pwd);; esac; }

need_docker() {
  command -v docker >/dev/null 2>&1 || { echo "!! docker not found on PATH" >&2; exit 1; }
  docker version >/dev/null 2>&1 || { echo "!! Docker is not running. Start Docker Desktop and retry." >&2; exit 1; }
}

# Build the pinned figures image (python + matplotlib) if missing.
figures_image() {
  if ! docker image inspect ebpf-figures >/dev/null 2>&1; then
    echo ">> building ebpf-figures image..." >&2
    docker build -t ebpf-figures "$(hostpath "$here/figures")" >/dev/null
  fi
}

# Build the ebpfkit-tiers image (ebpfkit-monitor + the 4-watchlist wrapper) if missing.
tiers_image() {
  if ! docker image inspect ebpfkit-tiers >/dev/null 2>&1; then
    echo ">> building ebpfkit-tiers image..." >&2
    docker build -t ebpfkit-tiers -f "$here/detectors/ebpfkit-tiers/Dockerfile" "$(hostpath "$here/detectors")" >/dev/null
  fi
}

has_flag() { local want="$1"; shift; for a in "$@"; do [ "$a" = "$want" ] && return 0; done; return 1; }

# -- DERIVED (fast, from committed measurement TSVs) ---------------------------

# Render one or more named figures (fig1..fig7); no names = all.
render_figures() {
  need_docker; figures_image
  docker run --rm -v "$(hostpath "$here/figures"):/figures" ebpf-figures "$@"
  echo ">> figures written to figures/out/"
}

# Regenerate results/attack-labels.csv from the measured per-sample TSVs. Pure stdlib.
attack_labels() {
  need_docker; figures_image   # ensures the python:3.12 base layer is pulled
  docker run --rm --entrypoint python \
    -v "$(hostpath "$here"):/repo" -w /repo ebpf-figures \
    results/build-attack-labels.py
}

# -- MEASUREMENT (opt-in; re-derives the TSVs the table is built from) ---------

# Re-measure the corpus. Static axis always; --vm adds the in-kernel axis (KVM, slow).
measure() {
  need_docker
  echo ">> [static] re-measuring the ebpfkit watchlist axis over the corpus..." >&2
  "$here/detectors/ebpfkit-tiers/scan-corpus.sh"
  if has_flag --vm "$@"; then
    echo ">> [vm] re-measuring the in-kernel load-time/bpftool/tracee axis (a KVM guest boot per sample; slow)..." >&2
    "$here/isolated-vm/runtime-matrix.sh"
    "$here/isolated-vm/runtime-matrix.sh" --generate
  else
    echo ">> (static axis only; add --vm to also rebuild results/runtime-corpus.tsv -- needs KVM, slow)" >&2
  fi
}

# -- BASELINES (real rootkits; static bytecode analysis, nothing is loaded/run) -

# ebpfkit: scan the operator-supplied object dropped in mal/ebpfkit/. ebpfkit is never built or run.
ebpfkit_baseline() {
  need_docker
  local dir="$here/mal/ebpfkit" obj=""
  if [ -f "$dir/main.o" ]; then
    obj="$dir/main.o"
  else
    for o in "$dir"/*.o; do [ -f "$o" ] && { obj="$o"; break; }; done
  fi
  if [ -z "$obj" ]; then
    cat >&2 <<'EOF'
!! No ebpfkit object found in mal/ebpfkit/.
   ebpfkit ships its compiled bytecode gzip-embedded in pkg/assets/probe.go, not as a
   loose .o. Decode that asset with any go-bindata tool and drop the result at
   mal/ebpfkit/main.o (gitignored), then re-run. The detector only scans the bytecode;
   ebpfkit is never built or run. Steps: rootkits/README.md. Recorded result:
   results/archive/baseline-ebpfkit.md.
EOF
    return 1
  fi
  tiers_image
  echo ">> scanning the real ebpfkit object with the detector (static, bytecode only):" >&2
  docker run --rm -v "$(hostpath "$(dirname "$obj")"):/samples:ro" ebpfkit-tiers "/samples/$(basename "$obj")" || true
  echo ">> recorded baseline: results/archive/baseline-ebpfkit.md" >&2
}

# Other real rootkits: build their objects (compile only) then scan them.
rootkit_baselines() {
  need_docker; tiers_image
  echo ">> building the other real-rootkit objects (compile only; nothing is run)..." >&2
  "$here/build-baselines.sh" || echo "!! some baseline builds failed; scanning what built" >&2
  echo ">> scanning built rootkit objects with the detector:" >&2
  local found=0 o
  for o in "$here"/mal/bad-bpf/*.bpf.o "$here"/mal/triplecross/kit.bpf.o; do
    [ -f "$o" ] || continue
    found=1
    docker run --rm -v "$(hostpath "$(dirname "$o")"):/samples:ro" ebpfkit-tiers "/samples/$(basename "$o")" || true
  done
  [ "$found" = 1 ] || echo "!! no rootkit objects produced; see rootkits/README.md" >&2
  echo ">> recorded baselines: results/baseline-rootkits.md, results/archive/{bad-bpf,triplecross}-baseline.md" >&2
}

usage() {
  cat <<'EOF'
reproduce.sh -- regenerate the paper's results (Docker-only unless noted).

DERIVED (fast; rebuilt from the committed measurement TSVs):
  figures            render every figure (fig1..fig7) -> figures/out/
  fig1 .. fig7       render one figure
                       fig1 capability coverage      fig2 detector coverage
                       fig3 coverage vs FP tradeoff   fig4 attacks no width catches
                       fig5 evasion-type breakdown    fig6 class x detector
                       fig7 capability x detector
  attack-labels      rebuild results/attack-labels.csv + print validation totals
  demo               benign false-positive table (ebpfkit-monitor static scan)
  scan <path.o>      scan one object at four watchlists (base -> V1 -> V2 -> V3)

MEASUREMENT (opt-in; re-derives the TSVs the table is built from):
  measure            [static] re-measure the ebpfkit watchlist axis over the corpus
                       -> results/ebpfkit-tiers-persample.tsv              (Docker, no VM)
  measure --vm       also re-measure the in-kernel load-time/bpftool/tracee axis
                       -> results/runtime-corpus.tsv          (slow; needs KVM)
  detector <name> <program>
                       one detector x one program verdict
                       name: static-scan | ebpfkit-monitor | bpftool | tracee | loadtime
                       bpftool/tracee/loadtime boot a disposable KVM guest (needs KVM)
  benign-matrix [--vm]
                       full benign matrix; --vm adds the VM detectors (needs KVM)

BASELINES (real rootkits; static bytecode analysis -- nothing is loaded or run):
  ebpfkit-baseline   scan the real ebpfkit object placed in mal/ebpfkit/ (static,
                       bytecode only; see rootkits/README.md to obtain the object)
  rootkit-baselines  build the other rootkit objects (compile only) and scan them

BUNDLES:
  all                attack-labels + figures + demo   (fast; from committed TSVs)
  all --vm           measure --vm + ebpfkit-baseline + rootkit-baselines, THEN
                       attack-labels + figures + demo  (full pipeline; slow, needs KVM)

  help               this message

Examples:
  ./reproduce.sh figures
  ./reproduce.sh fig2 fig3
  ./reproduce.sh attack-labels
  ./reproduce.sh scan detectors/samples/demo.bpf.o
  ./reproduce.sh measure
  ./reproduce.sh ebpfkit-baseline
  ./reproduce.sh all
EOF
}

cmd="${1:-help}"; shift || true
case "$cmd" in
  help|-h|--help)   usage ;;
  figures)          render_figures ;;
  fig1|fig2|fig3|fig4|fig5|fig6|fig7)
                    render_figures "$cmd" "$@" ;;
  attack-labels)    attack_labels ;;
  demo)             "$here/demo.sh" ;;
  scan)
    [ $# -ge 1 ] || { echo "usage: ./reproduce.sh scan <path.o>" >&2; exit 64; }
    "$here/detectors/ebpfkit-tiers/demo.sh" "$@" ;;
  measure)          measure "$@" ;;
  detector)
    [ $# -ge 2 ] || { echo "usage: ./reproduce.sh detector <name> <program>" >&2; exit 64; }
    "$here/isolated-vm/test.sh" "$@" ;;
  benign-matrix)    "$here/run-detectors.sh" "$@" ;;
  ebpfkit-baseline) ebpfkit_baseline ;;
  rootkit-baselines) rootkit_baselines ;;
  all)
    if has_flag --vm "$@"; then
      measure --vm
      ebpfkit_baseline || true
      rootkit_baselines || true
    fi
    attack_labels
    render_figures
    "$here/demo.sh" ;;
  *) echo "!! unknown target: $cmd" >&2; echo >&2; usage; exit 64 ;;
esac
