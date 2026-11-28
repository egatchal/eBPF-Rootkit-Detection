#!/bin/sh
# naive-helper-scan <file.bpf.o> — the MINIMAL helper-ID detector, kept as a deliberate
# contrast column to static-helper-scan. It flags the ControlPlane / LF eBPF Security Threat
# Model *core* in-program set {36, 58, 109, 112} by raw helper id ONLY:
#   NO context/attach rules, NO sibling helpers (#114/#148/#191/#147), NO kfunc reporting,
#   NO subprogram niceties, NO self-check.
# It exists to measure what the unrefined approach catches versus static-scan's refinements —
# i.e. to make "the minimal helper-ID approach" a real, runnable baseline rather than a claim.
# Same raw-byte call parsing as static-helper-scan (immune to objdump printing imm as decimal
# or hex), so differences in verdict are due to the RULES, not the parser.
#
# Exit: 0 = nothing flagged, 1 = a core-set helper present, 2 = tool/parse failure.
set -eu
obj="${1:?usage: naive-helper-scan <file.bpf.o>}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
llvm-objdump -d "$obj" > "$tmp/dis" 2> "$tmp/err" \
  || { cat "$tmp/err" >&2; echo "!! naive-helper-scan: llvm-objdump -d failed on $obj" >&2; exit 2; }

echo "== $obj  (naive: flat core set {36,58,109,112}, no context rules)"
awk '
BEGIN { nflag = split("36 58 109 112", F, " "); for (k=1;k<=nflag;k++) FLAG[F[k]]=1 }
/^Disassembly of section/ { sec=$4; sub(/:$/,"",sec); fn=""; next }
/^[0-9a-f]+ <.*>:$/ { l=$2; gsub(/[<>:]/,"",l); if (l !~ /^LBB/) fn=l; next }
$1 ~ /^[0-9a-f]+:$/ && $2 ~ /^[0-9a-f][0-9a-f]$/ {
  if ($2 != "85") next                      # 0x85 = BPF call opcode
  src = substr($3,1,1)                        # 0 = helper, 1 = bpf-to-bpf/kfunc, 2 = kfunc
  iv = strtonum("0x" $9 $8 $7 $6); if (iv >= 2147483648) iv -= 4294967296
  if (src == "0" && (iv in FLAG)) { key = sec " [" fn "]"; flag[key] = flag[key] " #" iv; tot++ }
}
END {
  for (k in flag) print "  program " k "  !! FLAGGED:" flag[k]
  print "  summary: " tot+0 " flagged (flat core set, no context/sibling/kfunc rules)"
  exit (tot > 0) ? 1 : 0
}
' "$tmp/dis" && rc=0 || rc=$?
exit "${rc:-0}"
