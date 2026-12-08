#!/bin/sh
# ebpfkit-tiers <file.bpf.o> — one tool (ebpfkit-monitor), four widening verdicts.
#
# Drives `ebpfkit-monitor report --asset <obj>` (static-analysis mode, no kernel) and
# applies four nested watchlists to the SAME parse output, so each tier changes only
# *what counts as dangerous*, never *how the bytecode is parsed*:
#
#   base : {36 probe_write_user, 58 override_return}            (ebpfkit as-published)
#   V1   : base + core dangerous helpers (109 112 114 117 147 148 191)
#   V2   : V1 + ubiquitous helpers (output 25/126/127/130/131/132,
#          kernel-read 113/115, net 9/10/11/26/65/68)           <- benign FP onset
#   V3   : V2 + off-axis attach-context (generic read #4 inside a uprobe/uretprobe)
#
# Helpers are matched by ebpfkit's printed `Bpf*` name (see README for the id->name map,
# derived from pkg/model/const.go). Helper 191 (copy_from_user_task) is beyond this 2021
# enum, so ebpfkit prints it as the literal `HelperFunc(191)`, which we also match.
#
# OFF-AXIS BLIND SPOTS (measured 2026-12-08, see README "Ground truth"): ebpfkit cannot
# express V3's fmod_ret-program-type or kfunc-by-name rules on THIS axis -- an fmod_ret
# object yields an empty report (program invisible) and kfunc call instructions are
# dropped from the helper report entirely. Those two off-axis true positives are a
# cross-parser (static-helper-scan / llvm-objdump) result; this tool records the blind
# spot rather than silently calling such objects clean.
#
# Exit: 0 = clean at every tier; 1 = flagged at >=1 tier; 2 = ebpfkit tool failure;
#       3 = empty report (no program visible -- the ebpfkit off-axis blind spot).
set -eu
obj="${1:?usage: ebpfkit-tiers <file.bpf.o>}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

if ! ebpfkit-monitor report --asset "$obj" > "$tmp/rep" 2> "$tmp/err"; then
  echo "!! ebpfkit-tiers: ebpfkit-monitor failed on $obj" >&2
  sed 's/^/   /' "$tmp/err" >&2
  exit 2
fi
# a .ksyms fallback warning on stderr is expected and benign (kfunc objects); surface it
grep -q 'falling back to instruction-only decode' "$tmp/err" 2>/dev/null && FELL_BACK=1 || FELL_BACK=0

awk -v obj="$obj" -v fellback="$FELL_BACK" '
BEGIN {
  split("BpfProbeWriteUser BpfOverrideReturn", A, " "); for (i in A) BASE[A[i]]=1
  split("BpfSendSignal BpfProbeReadUser BpfProbeReadUserStr BpfSendSignalThread BpfDPath BpfCopyFromUser HelperFunc(191)", B, " "); for (i in B) V1[B[i]]=1
  split("BpfPerfEventOutput BpfSeqPrintf BpfSeqWrite BpfRingbufOutput BpfRingbufReserve BpfRingbufSubmit BpfProbeReadKernel BpfProbeReadKernelStr BpfSkbStoreBytes BpfL3CsumReplace BpfL4CsumReplace BpfSkbLoadBytes BpfXdpAdjustTail BpfSkbLoadBytesRelative", C, " "); for (i in C) V2[C[i]]=1
  blk=""; nprog=0; nhelp=0; attach=""
}
/^Program types report/ { blk="pt"; next }
/^eBPF helpers report/  { blk="hp"; next }
/^Map types report/     { blk="mp"; next }
blk=="pt" && /^    \* / {
  nprog++; ptsec=$0; sub(/^    \* /,"",ptsec)
  if (ptsec ~ /^fmod_ret\//) fmodret = fmodret (fmodret?" ":"") ptsec   # V3 off-axis: return-override program type (no helper)
  next
}
blk=="hp" && /^  - .*:$/ {
  name=$0; sub(/^  - /,"",name); sub(/:$/,"",name)
  cur=name; present[name]=1; nhelp++; next
}
blk=="hp" && /^    \* .*: [0-9]+$/ {
  sec=$0; sub(/^    \* /,"",sec); sub(/: [0-9]+$/,"",sec)
  if (cur=="BpfProbeRead" && sec ~ /^uprobe\/|^uretprobe\//) attach = attach (attach?" ":"") sec
  next
}
END {
  # empty report => ebpfkit saw no program (off-axis blind spot, e.g. fmod_ret)
  empty = (nprog==0 && nhelp==0)

  bhit=""; v1hit=""; v2hit=""
  for (h in present) {
    if (h in BASE) bhit = bhit (bhit?" ":"") h
    else if (h in V1) v1hit = v1hit (v1hit?" ":"") h
    else if (h in V2) v2hit = v2hit (v2hit?" ":"") h
  }
  base_f = (bhit!="")
  v1_f   = (base_f || v1hit!="")
  v2_f   = (v1_f  || v2hit!="")
  v3_f   = (v2_f  || attach!="" || fmodret!="")

  printf "== %s\n", obj
  if (empty) {
    print  "  (ebpfkit reports no program -- off-axis blind spot; see notes)"
  } else {
    hp=""; for (h in present) hp = hp (hp?" ":"") h
    printf "  helpers present: %s\n", (hp==""?"(none watched)":hp)
  }
  printf "  base : %s\n", base_f ? ("FLAGGED  <- " bhit) : "clean"
  printf "  V1   : %s\n", v1_f   ? ("FLAGGED  <- " trim(bhit " " v1hit)) : "clean"
  printf "  V2   : %s\n", v2_f   ? ("FLAGGED  <- " trim(bhit " " v1hit " " v2hit)) : "clean"
  v3extra = v2_f ? trim(bhit " " v1hit " " v2hit) : ""
  if (attach!="")  v3extra = trim(v3extra " probe_read@" attach)
  if (fmodret!="") v3extra = trim(v3extra " fmod_ret[prog-type]:" fmodret)
  printf "  V3   : %s\n", v3_f   ? ("FLAGGED  <- " v3extra) : "clean"

  note=""
  if (empty) note = "empty report: ebpfkit decoded no program section at all (not even via fallback). Rare now that the fallback also runs on zero-program eager loads; if seen, the object has no executable PROGBITS the decoder recognises."
  else if (fellback=="1") note = "eager load fell back to instruction-only decode (a modern CO-RE object the 2021 loader cannot fully parse -- e.g. fmod_ret/lsm/iter sections or kfunc .ksyms). Directly-called helpers above are complete. One residual blind spot: KFUNC calls carry no helper id and are dropped in the fallback, so V3 kfunc-by-name stays a cross-parser result -- run static-helper-scan D3_KFUNC."
  if (note!="") printf "  notes: %s\n", note

  # machine-readable trailer for batch tabulation
  printf "TIERS\t%s\tbase=%d\tv1=%d\tv2=%d\tv3=%d\tstatus=%s\n", obj, base_f, v1_f, v2_f, v3_f, (empty?"empty":(fellback=="1"?"fallback":"ok"))

  exitcode = v3_f ? 1 : (empty ? 3 : 0)
  print exitcode > "/dev/stderr"
}
function trim(s){ gsub(/^ +| +$/,"",s); gsub(/  +/," ",s); return s }
' "$tmp/rep" 2> "$tmp/code"

rc="$(tail -n1 "$tmp/code" 2>/dev/null || echo 2)"
case "$rc" in 0|1|2|3) exit "$rc" ;; *) exit 2 ;; esac
