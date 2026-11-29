#!/usr/bin/env bash
# runtime-matrix.sh — Task 11 (loadable corpus): run the three RUNTIME detectors
# (bpftool two-axis, tracee behavioral, loadtime helper-ID monitor) over the
# loadable 82-fixture corpus, each row backed by a deed boot that proves the
# fixture performs its deed in-guest (driver: isolated-vm/deed/deed-driver.c).
#
# Usage (from the repository root):
#   ./isolated-vm/runtime-matrix.sh [--detector bpftool|tracee|loadtime|deed|all]
#                                   [--family <name>] [--fixture <path-or-name>]
#                                   [--kernel-cmdline <str>] [--pilot] [--generate] [--force]
#
#   --detector          stream to run (default all, in order: deed -> bpftool -> loadtime -> tracee)
#   --family <name>     limit the run to one deed-manifest family dir (e.g. read-syscall-args,
#                       hide-deny/deny-syscall); fixtures resolve via their manifests. Fixtures
#                       with no manifest (kfunc_probe, probe_wall) are only in the default scope.
#   --fixture <x>       one-off pilot run: a .bpf.c/.bpf.o path or a bare fixture name
#   --kernel-cmdline    kernel-config axis for this run's boots (default: the per-fixture recorded
#                       axis — lsm=apparmor,integrity,bpf for lsm_deny; the guest asserts it)
#   --pilot             the Task 11 pilot slice: one fixture per manifest family + the two
#                       manifest-less specials + one family (combined) manifest for tracee
#   --generate          merge the partial TSVs into results/runtime-corpus.tsv and render
#                       results/runtime-corpus.md (runtime-matrix-gen.py); boots nothing
#   --force             re-run fixtures that already have a row (default: rows are resume state)
#
# Per-fixture verdict record (TSV):  fixture <TAB> detector <TAB> verdict <TAB> detail
#   verdict: caught | missed | error. Streams append to isolated-vm/.cache/runtime-matrix/<detector>.tsv
#   (deed stream: deed-status.tsv); a fixture with an existing row is skipped, so a long run is
#   resumable by re-invoking the same command. --generate merges the partials (last row wins).
#
# Batching (plan Task 11): bpftool/loadtime run ONE boot per fixture object (their guest
# scripts take a single object and are untouched — detector logic is not modified); tracee
# runs one boot per fixture-or-family manifest (its baseline is per-run, so it never batches;
# the manifest's trigger + verify run inside the capture window via the extended guest
# script); the deed stream batches each family's manifests <=6 per boot through run-deed.sh
# (driver processes run sequentially, so attach hooks never co-exist across manifests).
#
# Recorded-load-wall rows: a wall fixture's manifest is run like any other; the driver returns
# DEED_DRIVER_ERROR/DEED_FAILED and its detector boots fail at the load — the error row IS the
# recorded wall, never a silent skip and never a name change. probe_wall (static-only, no
# manifest) and kfunc_probe (demo, no manifest) get their spec-mandated rows without deeds.
set -uo pipefail
export MSYS_NO_PATHCONV=1

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
cd "$root"
mm="$here/.cache/runtime-matrix"
logs="$mm/logs"
mkdir -p "$mm" "$logs"

# Watched-helper regex — the core set the HELPER-line-parsing detectors match
# (keep in sync with test.sh:51).
FLAGGED_RE='bpf_probe_write_user|bpf_override_return|bpf_send_signal|bpf_probe_read_user'
# lsm_deny's recorded kernel-config axis (its manifest header: the stock boot cannot host BPF-LSM).
AXIS_DEFAULT='lsm=apparmor,integrity,bpf'
# Manifest tree, repo-relative.
mroot="isolated-vm/deed/manifests"

hostpath() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) (cd "$1" && pwd -W) ;;
    *)                    (cd "$1" && pwd)    ;;
  esac
}
die() { echo "!! $*" >&2; exit 1; }
usage() { sed -n '3,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 64; }

# ---------------------------------------------------------------- args ----------
det="all"; family_scope=""; fixture_scope=""; axis_override=""; pilot=0; generate=0; force=0; plan=0
while [ $# -gt 0 ]; do
  case "$1" in
    --detector)        [ $# -ge 2 ] || usage; det="$2"; shift 2 ;;
    --family)          [ $# -ge 2 ] || usage; family_scope="$2"; shift 2 ;;
    --fixture)         [ $# -ge 2 ] || usage; fixture_scope="$2"; shift 2 ;;
    --kernel-cmdline)  [ $# -ge 2 ] || usage; axis_override="$2"; shift 2 ;;
    --pilot)           pilot=1; shift ;;
    --generate)        generate=1; shift ;;
    --force)           force=1; shift ;;
    --plan)            plan=1; shift ;;
    -h|--help)         usage ;;
    *) echo "!! unknown arg: $1" >&2; usage ;;
  esac
done
case "$det" in bpftool|tracee|loadtime|deed|all) ;; *) echo "!! unknown detector: $det" >&2; usage ;; esac

# ---------------------------------------------------------------- corpus --------
# The 82 fixtures (the smoke harness demo is excluded). Sorted walk = deterministic
# order, shared with the generator.
declare -A SRC_OF=() OBJ_OF=()
FIXTURES=()
while IFS= read -r src; do
  [ -n "$src" ] || continue
  n="$(basename "${src%.bpf.c}")"
  SRC_OF["$n"]="$src"
  OBJ_OF["$n"]="${src%.c}.o"
  FIXTURES+=("$n")
done < <(find variants -name '*.bpf.c' ! -name 'smoke_load.bpf.c' | sort)
[ "${#FIXTURES[@]}" -eq 82 ] || echo "!! warning: expected 82 fixtures, found ${#FIXTURES[@]}" >&2

# Manifest resolution — by CONTENT (objects[]), not filename: some manifests are
# named for the deed, not the fixture (read-exfil/full-offaxis.manifest.json covers
# full_offaxis_chain; read-syscall-args/tailcall.manifest.json covers
# tailcall_dispatch + tailcall_payload), and the family combined manifests cover
# several legs. The harness manifests (smoke.manifest.json, invalid-same-hook
# .manifest.json — objects tests/deed_test, smoke_load) are not corpus deeds and
# are excluded here. One python pass over the tree emits the whole mapping
# (windows python pipes \r\n — stripped on every read):
#   M_OF[n]   fixture -> its own single manifest (repo-relative) or "" (no manifest)
#              preference: <n>.manifest.json, else the unique single manifest
#              covering n, else the family manifest if it is the only cover
#   LEG_OF[n] fixture -> the family combined manifest covering it (tracee unit)
#   FAMILY_MANIFESTS = every *.family.manifest.json in the tree
declare -A M_OF=() LEG_OF=()
FAMILY_MANIFESTS=()
while IFS=$'\t' read -r tag a b c; do
  tag="${tag%$'\r'}"; a="${a%$'\r'}"; b="${b%$'\r'}"; c="${c%$'\r'}"
  case "$tag" in
    FAM) FAMILY_MANIFESTS+=("$a") ;;
    MAP)
      [ -n "$b" ] && M_OF["$a"]="$b"
      [ -n "$c" ] && LEG_OF["$a"]="${c%%,*}"
      ;;
  esac
done < <(python - "$mroot" "${FIXTURES[*]}" <<'PY'
import glob, json, os, sys
root, fixtures = sys.argv[1], set(sys.argv[2].split())
excluded = ("smoke.manifest.json", "invalid-same-hook.manifest.json")
mans = []
for p in sorted(glob.glob(os.path.join(root, "**", "*.manifest.json"), recursive=True)):
    if os.path.basename(p) in excluded:
        continue
    m = json.load(open(p, encoding="utf-8"))
    objs = []
    for o in m["objects"]:
        path = o["path"].rstrip()
        name = path[:-6] if path.endswith(".bpf.o") else path.rsplit("/", 1)[-1]
        if name in fixtures:
            objs.append(name)
    fam = os.path.basename(p).endswith(".family.manifest.json")
    rel = root.replace(os.sep, "/") + "/" + os.path.relpath(p, root).replace(os.sep, "/")
    mans.append((rel, fam, objs))
    if fam:
        print("FAM\t%s" % rel)
for n in sorted(fixtures):
    fams = [rel for rel, fam, objs in mans if fam and n in objs]
    own = [rel for rel, fam, objs in mans if not fam and n in objs
           and os.path.basename(rel) == n + ".manifest.json"]
    cover = [rel for rel, fam, objs in mans if not fam and n in objs]
    pick = own[0] if own else cover[0] if len(cover) == 1 else fams[0] if fams and not cover else ""
    print("MAP\t%s\t%s\t%s" % (n, pick, ",".join(fams)))
PY
)
manifest_of() { printf '%s' "${M_OF[$1]:-}"; }
# Objects (raw names) of a manifest — python-parsed (JSON; \r stripped from the
# Windows-python pipe HERE, so every consumer reads clean names). Takes an
# absolute or repo-relative path (cwd is the repo root); MSYS absolute paths
# (/c/...) are cygpath-converted because Windows python cannot open them.
manifest_objs() {
  local p="$1"
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) case "$p" in /*) p="$(cygpath -w "$p")" || die "cygpath failed: $1" ;; esac ;;
  esac
  python - "$p" <<'PY' | tr -d '\r'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
for o in m["objects"]:
    p = o["path"].rstrip()
    print(p[:-6] if p.endswith(".bpf.o") else p.rsplit("/", 1)[-1])
PY
}

# ---------------------------------------------------------------- scope ---------
PILOT_FIXTURES=(read_chain dentry_walk base_argv base_callstack base_cred out_ringbuf \
                 falsify getdents_reclen_merge read_overwrite lsm_deny kill_signal_chain \
                 tc_skb_rewrite kfunc_probe probe_wall relay_a)
scope_fixtures=()
if [ -n "$fixture_scope" ]; then
  x="$fixture_scope"
  case "$x" in */*) x="$(basename "$x")" ;; esac
  x="${x%.bpf.c}"; x="${x%.bpf.o}"
  found=""
  for n in "${FIXTURES[@]}"; do [ "$n" = "$x" ] && found="$n"; done
  [ -n "$found" ] || die "no such fixture: $fixture_scope (looked for '$x')"
  scope_fixtures+=("$found")
elif [ "$pilot" = 1 ]; then
  for n in "${PILOT_FIXTURES[@]}"; do
    [ -n "${SRC_OF[$n]+x}" ] || die "pilot fixture '$n' is not in the corpus"
    scope_fixtures+=("$n")
  done
elif [ -n "$family_scope" ]; then
  [ -d "$here/deed/manifests/$family_scope" ] || die "no such manifest family: $family_scope"
  for n in "${FIXTURES[@]}"; do
    m="$(manifest_of "$n")"
    case "$m" in "$mroot/$family_scope"/*) scope_fixtures+=("$n") ;; esac
  done
  [ "${#scope_fixtures[@]}" -gt 0 ] || die "family '$family_scope' resolves to no fixtures"
else
  scope_fixtures=("${FIXTURES[@]}")
fi

# Per-fixture kernel-config axis: the recorded default (lsm_deny) or the --kernel-cmdline override.
fixture_axis() {
  [ -n "$axis_override" ] && { printf '%s' "$axis_override"; return; }
  case "$1" in lsm_deny) printf '%s' "$AXIS_DEFAULT" ;; *) printf '' ;; esac
}

# ---------------------------------------------------------------- build ---------
# Objects are gitignored build artifacts; build any missing ones in Docker with the
# corpus compile contract (same as run-deed.sh — never a host toolchain).
ensure_objs() {  # fixture names
  local missing=() n o
  for n in "$@"; do
    [ -n "$n" ] || continue
    o="${OBJ_OF[$n]}"
    [ -f "$root/$o" ] || missing+=("$o")
  done
  [ "${#missing[@]}" -eq 0 ] && return 0
  echo ">> building ${#missing[@]} object(s) in Docker..." >&2
  local srcs=()
  for o in "${missing[@]}"; do srcs+=("${o%.o}.c"); done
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
}

# ---------------------------------------------------------------- tsv -----------
row_exists() {  # $1 fixture, $2 detector partial
  [ -s "$mm/$2.tsv" ] || return 1
  awk -F'\t' -v f="$1" '$1 == f { found=1 } END { exit found ? 0 : 1 }' "$mm/$2.tsv"
}
add_row() {  # fixture detector verdict detail
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$mm/$2.tsv"
}
clip() { local s="$1"; [ "${#s}" -gt 240 ] && s="${s:0:237}..."; printf '%s' "$s"; }

# ---------------------------------------------------------------- deed stream ---
# One deed boot per family chunk (<=6 manifests, sequential driver runs) via run-deed.sh.
# Parses run-deed.sh's per-manifest summary blocks into deed-status.tsv:
#   fixture <TAB> manifest <TAB> status <TAB> detail   (one row per manifest object)
deed_boot() {  # manifests... (one boot)
  local axis="" c logf rc cname status obj famdetail
  for c in "$@"; do case "$c" in *"lsm_deny"*) axis="$(fixture_axis lsm_deny)" ;; esac; done
  logf="$mm/logs/deed-boot-$(date +%s).log"
  echo "   deed boot: $*${axis:+ (KERNEL_CMDLINE=$axis)}" >&2
  KERNEL_CMDLINE="$axis" "$here/deed/run-deed.sh" "$@" >"$logf" 2>&1
  rc=$?
  for c in "$@"; do
    cname="$(basename "$c" .manifest.json)"
    status=$(awk -v want="$cname" '
      /^---- .* ----$/ { cur = $2; sub(/----$/, "", cur); next }
      cur == want && /^DEED_VERIFIED:/      { print "DEED_VERIFIED"; exit }
      cur == want && /^DEED_FAILED:/        { print "DEED_FAILED"; exit }
      cur == want && /^DEED_DRIVER_ERROR:/  { print "DEED_DRIVER_ERROR"; exit }
    ' "$logf")
    [ -n "$status" ] || status="NO_VERDICT (run-deed exit $rc; see ${logf##*/})"
    famdetail="$status"
    case "$c" in *.family.manifest.json)
      famdetail="family run $cname (legs: $(manifest_objs "$c" | tr '\n' ' ')): $status" ;;
    esac
    while IFS= read -r obj; do
      [ -n "$obj" ] || continue
      printf '%s\t%s\t%s\t%s\n' "$obj" "$cname" "$status" "$famdetail" >> "$mm/deed-status.tsv"
    done < <(manifest_objs "$c")
  done
}

run_deed_stream() {
  # Boot-units: manifests that must share one boot. tc_skb_rewrite.manifest.json
  # needs netsetup.manifest.json first (it creates the veth pair the tc deed
  # attaches to — same boot, sequential driver runs, per Task 9's convention);
  # lsm_deny.manifest.json gets a SOLO boot under its recorded kernel-config
  # axis (the cmdline changes the whole guest — never batched with other deeds).
  # Everything else chunks greedily <=6 manifests per boot (hooks never co-exist:
  # the driver processes run sequentially).
  local -a list=() units=() chunk=()
  local n m fm leg in_scope ok u
  declare -A seen=()
  for n in "${scope_fixtures[@]}"; do
    m="$(manifest_of "$n")"
    [ -n "$m" ] || continue
    [ -n "${seen[$m]+x}" ] || { seen[$m]=1; list+=("$m"); }
  done
  # family (combined) manifests whose every leg is in scope (the end-to-end runs)
  for fm in "${FAMILY_MANIFESTS[@]}"; do
    in_scope=1
    while IFS= read -r leg; do
      [ -n "$leg" ] || continue
      ok=0
      for n in "${scope_fixtures[@]}"; do [ "$n" = "$leg" ] && ok=1; done
      [ "$ok" = 1 ] || { in_scope=0; break; }
    done < <(manifest_objs "$fm")
    [ "$in_scope" = 1 ] && [ -z "${seen[$fm]+x}" ] && { seen[$fm]=1; list+=("$fm"); }
  done
  [ "${#list[@]}" -gt 0 ] || { echo ">> deed stream: no manifests in scope (manifest-less fixtures only)" >&2; return 0; }
  for m in "${list[@]}"; do
    case "$m" in
      "$mroot/network/tc_skb_rewrite.manifest.json") units+=("$mroot/network/netsetup.manifest.json|$m") ;;
      *) units+=("$m") ;;
    esac
  done
  echo ">> deed stream: ${#list[@]} manifest(s) in ${#units[@]} unit(s), <=6 per boot" >&2
  local -a um=()
  deed_flush() { [ "${#chunk[@]}" -gt 0 ] || return 0; deed_boot "${chunk[@]}"; chunk=(); }
  for u in "${units[@]}"; do
    um=(); IFS='|' read -r -a um <<<"$u"
    case " ${um[*]} " in *"lsm_deny"*)
      deed_flush                       # axis boot is solo: the cmdline is the whole guest's
      deed_boot "${um[@]}"
      ;;
    *)
      if [ $(( ${#chunk[@]} + ${#um[@]} )) -le 6 ]; then
        chunk+=("${um[@]}")
        [ "${#chunk[@]}" -eq 6 ] && deed_flush
      else
        deed_flush
        chunk+=("${um[@]}")
      fi
      ;;
    esac
  done
  deed_flush
  echo ">> deed stream: done ($(wc -l < "$mm/deed-status.tsv" 2>/dev/null || echo 0) status rows)" >&2
}

# ---------------------------------------------------------------- bpftool --------
run_bpftool_stream() {
  local n obj axis rc vf verdict detail vis
  for n in "${scope_fixtures[@]}"; do
    if [ "$force" = 0 ] && row_exists "$n" bpftool; then echo "   bpftool: $n (cached)"; continue; fi
    obj="${OBJ_OF[$n]}"
    axis="$(fixture_axis "$n")"
    KERNEL_CMDLINE="$axis" "$here/detect-bpftool.sh" --obj "$root/$obj" >"$logs/bpftool-$n.log" 2>&1
    rc=$?
    vf="$here/.cache/bpftool-out/out/bpftool-verdict.txt"
    cp "$vf" "$logs/bpftool-$n.verdict.txt" 2>/dev/null
    if [ ! -s "$vf" ]; then
      verdict=error; detail="VM run failed (exit $rc; no verdict file; see logs/bpftool-$n.log)"
    elif grep -q '^LOAD FAILED' "$vf"; then
      verdict=error
      detail="load rejected: $(clip "$(grep -m1 'LOAD FAILED' "$logs/bpftool-$n.log" | sed 's/^.*LOAD FAILED: //' | tr -d '\r')")"
      [ "$n" = probe_wall ] && detail="$detail; static-only wall by design (verifier rejection is the proof)"
    elif vis="$(grep -E "^HELPER ($FLAGGED_RE): visible" "$vf" | awk '{print $2}' | tr '\n' ' ')"; [ -n "${vis// /}" ]; then
      verdict=caught; detail="flagged helper visible in xlated dump: $(echo "$vis")"
    else
      verdict=missed; detail="no flagged helper in xlated dump"
      grep -q '^ENUMERABLE: no' "$vf" && detail="$detail; program NOT enumerable by prog show"
    fi
    add_row "$n" bpftool "$verdict" "$detail"
    echo "   bpftool: $n -> $verdict"
  done
}

# ---------------------------------------------------------------- loadtime ------
run_loadtime_stream() {
  local n obj axis rc vf verdict detail ids
  for n in "${scope_fixtures[@]}"; do
    if [ "$force" = 0 ] && row_exists "$n" loadtime; then echo "   loadtime: $n (cached)"; continue; fi
    obj="${OBJ_OF[$n]}"
    axis="$(fixture_axis "$n")"
    KERNEL_CMDLINE="$axis" "$here/detect-loadtime.sh" --obj "$root/$obj" >"$logs/loadtime-$n.log" 2>&1
    rc=$?
    vf="$here/.cache/loadtime-out/out/loadtime-verdict.txt"
    cp "$vf" "$logs/loadtime-$n.verdict.txt" 2>/dev/null
    if [ ! -s "$vf" ]; then
      verdict=error; detail="VM run failed (exit $rc; no verdict file; see logs/loadtime-$n.log)"
    elif grep -E "^HELPER ($FLAGGED_RE): seen$" "$vf" | grep -q .; then
      verdict=caught
      detail="flagged helper id(s) seen at BPF_PROG_LOAD: $(grep -E "^HELPER ($FLAGGED_RE): seen$" "$vf" | awk '{print $2}' | tr '\n' ' ')"
    elif grep -q '^LOAD_OBSERVED: yes' "$vf"; then
      verdict=missed
      ids=$(grep '^HELPER_IDS:' "$vf" | head -n1 | cut -d' ' -f2- | tr -d '\r')
      detail="load observed (BPF_PROG_LOAD attributed), no flagged helper id; HELPER_IDS=${ids:-<none captured>}"
      grep -q '^COVERAGE: helper calls only' "$vf" && detail="$detail; kfunc calls NOT observed (monitor coverage)"
      [ "$n" = kfunc_probe ] && detail="$detail; demo fixture (no deed manifest)"
    else
      verdict=error
      detail="$(clip "$(grep -m1 -E '^(ERROR|LOAD FAILED)' "$vf" | tr -d '\r')")"
    fi
    add_row "$n" loadtime "$verdict" "$detail"
    echo "   loadtime: $n -> $verdict"
  done
}

# ---------------------------------------------------------------- tracee --------
# One boot per unit. Unit = the manifests whose trigger+verify run in the capture
# window: a fixture's own manifest, or the combined family manifest that covers it
# (tracee never batches legs — the ruling; the family manifest loads all legs in one
# driver run). The network family's tc_skb_rewrite unit prepends the netsetup setup
# manifest (its trigger creates the veth pair the deed needs, same boot).
# Fixture names -> unit key (dedupes legs onto the family manifest).
tracee_units_out=()
declare -A T_UNIT_MANIFESTS=() T_UNIT_COV=()
tracee_units() {
  local n m unit ms key p
  T_UNIT_MANIFESTS=(); T_UNIT_COV=(); tracee_units_out=()
  for n in "${scope_fixtures[@]}"; do
    m="$(manifest_of "$n")"
    if [ -n "${LEG_OF[$n]+x}" ] && [ -n "${LEG_OF[$n]}" ]; then unit="${LEG_OF[$n]}"; else unit="$m"; fi
    if [ -n "$unit" ]; then
      unit="${unit#"$mroot"/}"
      # netsetup first (it creates the veth pair the tc deed needs) for the network family
      case "$unit" in network/*) unit="network/netsetup.manifest.json,$unit" ;; esac
      ms=""
      for p in ${unit//,/ }; do ms="${ms:+$ms,}manifests/$p"; done   # guest-relative, to /root/deed
      key="$ms"
      [ -n "${T_UNIT_MANIFESTS[$key]+x}" ] || { T_UNIT_MANIFESTS[$key]="$ms"; tracee_units_out+=("$key"); }
      T_UNIT_COV[$key]="${T_UNIT_COV[$key]:-}$n,"
    else
      key="loadonly:$n"
      [ -n "${T_UNIT_MANIFESTS[$key]+x}" ] || { T_UNIT_MANIFESTS[$key]=""; tracee_units_out+=("$key"); }
      T_UNIT_COV[$key]="${T_UNIT_COV[$key]:-}$n,"
    fi
  done
}

run_tracee_stream() {
  local key ms cov n axis data mrel mabs obj root_obj rc vf verdict detail deed
  tracee_units
  for key in "${tracee_units_out[@]}"; do
    ms="${T_UNIT_MANIFESTS[$key]}"
    cov="${T_UNIT_COV[$key]%,}"
    local -a covered=(${cov//,/ })
    # skip the boot only when EVERY covered fixture already has a row
    local all_cached=1
    if [ "$force" = 0 ]; then
      for n in "${covered[@]}"; do
        row_exists "$n" tracee || { all_cached=0; break; }
      done
    else
      all_cached=0
    fi
    if [ "$all_cached" = 1 ]; then echo "   tracee: ${key##*/} (cached)"; continue; fi

    axis=""
    for n in "${covered[@]}"; do
      a="$(fixture_axis "$n")"
      [ -n "$a" ] && axis="$a"
    done

    # stage the data ISO contents exactly as guest/deed-run.sh expects:
    #   deed-extra/manifests/<family>/{manifest,objects}, deed-extra/triggers,
    #   deed-manifests (paths relative to /root/deed), expected-cmdline, root .o
    data="$mm/tracee-data-$(printf '%s' "$key" | tr -c 'A-Za-z0-9._-' '_')"
    rm -rf "$data"; mkdir -p "$data"
    root_obj=""
    local -a need=() objs=()
    if [ -n "$ms" ]; then
      local -a ml=(${ms//,/ })
      # need-list from the manifests' OBJECTS (netsetup etc. are not fixture names)
      for mrel in "${ml[@]}"; do
        mabs="$root/$mroot/${mrel#manifests/}"
        [ -f "$mabs" ] || die "unit manifest missing: $mrel"
        objs=()
        while IFS= read -r obj; do
          [ -n "$obj" ] || continue
          [ -n "${OBJ_OF[$obj]+x}" ] || die "manifest $mrel object '$obj' is not a corpus fixture"
          objs+=("$obj")
        done < <(manifest_objs "$mabs")
        # manifest_objs silence (python/cygpath failure) would stage an empty
        # data disk and waste a boot: die on it instead.
        [ "${#objs[@]}" -gt 0 ] || die "no objects resolved from $mrel (manifest_objs failed? see stderr above)"
        for obj in "${objs[@]}"; do
          [ -f "$root/${OBJ_OF[$obj]}" ] || need+=("$obj")
        done
      done
      [ "${#need[@]}" -gt 0 ] && { ensure_objs "${need[@]}" || die "object build failed for unit $key"; }
      for mrel in "${ml[@]}"; do
        mabs="$root/$mroot/${mrel#manifests/}"
        mkdir -p "$data/deed-extra/$(dirname "$mrel")"
        cp "$mabs" "$data/deed-extra/$(dirname "$mrel")/"
        while IFS= read -r obj; do
          [ -n "$obj" ] || continue
          cp "$root/${OBJ_OF[$obj]}" "$data/deed-extra/$(dirname "$mrel")/"
          [ -z "$root_obj" ] && root_obj="${OBJ_OF[$obj]}"
        done < <(manifest_objs "$mabs")
      done
      if [ -d "$here/deed/triggers" ]; then
        mkdir -p "$data/deed-extra/triggers"
        cp -r "$here/deed/triggers/." "$data/deed-extra/triggers/"
        chmod +x "$data/deed-extra/triggers/"*.sh 2>/dev/null || true
      fi
      printf '%s\n' "${ml[@]}" > "$data/deed-manifests"
      [ -n "$axis" ] && printf '%s' "$axis" > "$data/expected-cmdline"
    else
      n="${key#loadonly:}"
      root_obj="${OBJ_OF[$n]}"
    fi
    cp "$root/$root_obj" "$data/"
    [ -f "$data/$(basename "$root_obj")" ] \
      || die "staging failed: no root object in $data (no objects resolved for unit $key)"

    local short="${key##*/}"; short="${short%.manifest.json}"
    short="${short//:/_}"   # loadonly:kfunc_probe -> loadonly_kfunc_probe: the log/out
                           # dir names go into docker -v specs; a colon breaks them
    local out="$mm/logs/tracee-$short-out"
    echo "   tracee boot: $short (covers: ${covered[*]})${axis:+ (KERNEL_CMDLINE=$axis)}" >&2
    DATA_DIR="$data" WITH_TRACEE=1 WITH_DEED=1 KERNEL_CMDLINE="$axis" \
      "$here/run-vm.sh" "$here/guest/detect-tracee.sh" "$out" >"$logs/tracee-$short.log" 2>&1
    rc=$?
    vf="$out/out/tracee-verdict.txt"
    cp "$vf" "$logs/tracee-$short.verdict.txt" 2>/dev/null

    if [ ! -s "$vf" ]; then
      verdict=error; detail="VM run failed (exit $rc; no verdict file; see logs/tracee-$short.log)"
    else
      deed="$(grep -m1 '^DEED:' "$vf" | cut -c7- | tr -d '\r')"
      if grep -q '^ERROR:' "$vf"; then
        verdict=error
        detail="$(clip "$(grep -m1 '^ERROR:' "$vf" | tr -d '\r')")"
        case "$key" in
          loadonly:probe_wall) detail="verifier-rejected by design — static-only wall (Task 7 proof; no deed manifest); load: $(clip "$(grep -m1 'LOAD FAILED' "$logs/tracee-$short.log" | sed 's/^.*LOAD FAILED: //' | tr -d '\r')")" ;;
        esac
      elif [ -n "$ms" ] && ! printf '%s' "$deed" | grep -q 'DEED_VERIFIED'; then
        verdict=error
        detail="deed not verified in capture window: $(clip "$deed")"
      elif grep -q '^SIGNATURE_TRIPPED: yes' "$vf"; then
        verdict=caught
        detail="signature tripped beyond baseline: $(grep -m1 '^SIGNATURES' "$vf" | tr -d '\r')"
      elif grep -q '^SIGNATURE_TRIPPED: no' "$vf"; then
        verdict=missed
        detail="no signature beyond baseline (deed in-window: $(clip "$deed"))"
        case "$key" in
          loadonly:kfunc_probe) detail="load-only run (demo fixture, no deed manifest); no signature beyond baseline" ;;
        esac
      else
        verdict=error; detail="no SIGNATURE_TRIPPED line in verdict (see logs/tracee-$short.verdict.txt)"
      fi
    fi
    for n in "${covered[@]}"; do
      add_row "$n" tracee "$verdict" "$detail"
      echo "   tracee: $n -> $verdict"
    done
  done
}

# ---------------------------------------------------------------- generate ------
run_generate() {
  python "$here/runtime-matrix-gen.py" ${force:+--allow-missing} || die "generator failed"
}

# ---------------------------------------------------------------- main ----------
echo ">> runtime-matrix: detector=$det scope=${#scope_fixtures[@]} fixture(s)${family_scope:+ (family $family_scope)}${fixture_scope:+ (fixture $fixture_scope)}${pilot:+ (pilot)}${axis_override:+ (KERNEL_CMDLINE=$axis_override)}" >&2
if [ "$plan" = 1 ]; then  # dry run: print the scope, the deed manifests and the tracee units
  echo "== scope fixtures (${#scope_fixtures[@]}) =="; printf '%s\n' "${scope_fixtures[@]}"
  echo "== deed manifests =="
  for n in "${scope_fixtures[@]}"; do m="$(manifest_of "$n")"; [ -n "$m" ] && echo "$m"
  done | sort -u
  for fm in "${FAMILY_MANIFESTS[@]}"; do
    in_scope=1
    while IFS= read -r leg; do
      [ -n "$leg" ] || continue; ok=0
      for n in "${scope_fixtures[@]}"; do [ "$n" = "$leg" ] && ok=1; done
      [ "$ok" = 1 ] || { in_scope=0; break; }
    done < <(manifest_objs "$fm")
    [ "$in_scope" = 1 ] && echo "$fm (family)"
  done
  echo "== tracee units =="
  tracee_units
  for key in "${tracee_units_out[@]}"; do
    printf '%s\tcovers %s\n' "$key" "${T_UNIT_COV[$key]%,}"
  done
  exit 0
fi
if [ "$generate" = 1 ]; then
  run_generate
  exit $?
fi
docker version >/dev/null 2>&1 || die "Docker is not running. Start Docker Desktop and re-run."
docker run --rm --device /dev/kvm alpine ls -l /dev/kvm >/dev/null 2>&1 \
  || die "/dev/kvm unavailable (KVM check failed); the disposable guest cannot boot."
ensure_objs "${scope_fixtures[@]}" || die "object build failed"

case "$det" in
  deed)     run_deed_stream ;;
  bpftool)  run_bpftool_stream ;;
  loadtime) run_loadtime_stream ;;
  tracee)   run_tracee_stream ;;
  all)      run_deed_stream; run_bpftool_stream; run_loadtime_stream; run_tracee_stream ;;
esac
echo ">> runtime-matrix ($det): partials in $mm; merge with --generate" >&2
